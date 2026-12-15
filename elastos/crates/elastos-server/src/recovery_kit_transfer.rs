//! An operator can stage an existing archive on the destination Home. The
//! browser submits a small possession credential under the usual recovery
//! approval. Only the local CLI accepts filesystem paths.
use crate::collaboration_core::{
    ensure_owner_only_directory, validate_owner_only_directory, validate_owner_only_regular_file,
};
use anyhow::{bail, ensure, Context};
use elastos_common::host_memory::{observe_host_memory, HostMemory, MemoryPressure};
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::ffi::{CStr, CString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Seek, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

const DIRECTORY: &str = "recovery-kit-transfer";
const ENABLED: &str = ".local-export-enabled";
const KEY_NAME: &str = ".possession-key";
const REFERENCE: &str = "elastos.full-recovery-bundle.local-reference/v1";
const PLAIN: &str = "elastos.full-recovery-bundle/v1";
const PASSWORD: &str = "elastos.full-recovery-bundle.package/v1";

#[derive(clap::Subcommand)]
pub enum Command {
    /// Prepare a private local copy and a small reference for the file picker.
    /// Stage a private large copy of an existing Recovery Kit for Home or System.
    Stage {
        #[arg(long)]
        file: PathBuf,
    },
    /// Allow System to save an approved Recovery Kit on this Home.
    EnableExport,
    /// List saved Recovery Kits stored on this Home.
    List,
    /// Remove saved Recovery Kits from this Home after copying them offline.
    Remove {
        #[arg(long, conflicts_with = "all", required_unless_present = "all")]
        sha256: Option<String>,
        #[arg(long, required_unless_present = "sha256")]
        all: bool,
    },
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub(crate) struct SavedLocalArchive {
    pub(crate) folder: &'static str,
    pub(crate) sha256: String,
    pub(crate) filename: String,
    pub(crate) bytes: u64,
    pub(crate) kind: String,
    pub(crate) encrypted: bool,
    pub(crate) has_profile: bool,
    pub(crate) principal_id: String,
    pub(crate) localhost_root: String,
}

const MAX_REFERENCE_BYTES: usize = 32 * 1024;

pub fn run(command: Command, data_dir: &Path) -> anyhow::Result<()> {
    match command {
        Command::Stage { file } => {
            let descriptor = stage_file(data_dir, &file)?;
            let filename = descriptor["sha256"]
                .as_str()
                .context("missing archive digest")?;
            println!("Select this private reference in Home or System:");
            println!(
                "{}",
                data_dir
                    .join(DIRECTORY)
                    .join(format!("{filename}.reference.json"))
                    .display()
            );
            println!("Keep the original Recovery Kit for your offline backup.");
        }
        Command::EnableExport => {
            enable_export(data_dir)?;
            println!("In System, open Recovery Kit and choose the option to save the archive on this Home.");
        }
        Command::List => {
            let archives = list_saved_archives(data_dir, None)?;
            if archives.is_empty() {
                println!(
                    "No saved Recovery Kits found in {}.",
                    data_dir.join(DIRECTORY).display()
                );
            } else {
                for archive in archives {
                    let protection = if archive.encrypted {
                        "password-protected"
                    } else {
                        "plain text (NOT encrypted; no password set)"
                    };
                    println!(
                        "{}  {}  {} bytes  {}  [remove: elastos recovery-kit remove --sha256 {}]",
                        archive.sha256, archive.filename, archive.bytes, protection, archive.sha256
                    );
                }
            }
        }
        Command::Remove { sha256, all } => {
            if all {
                let removed = remove_all_saved_archives(data_dir, None)?;
                println!("Removed {removed} saved Recovery Kit(s) from this Home.");
            } else if let Some(sha256) = sha256 {
                if remove_saved_archive(data_dir, &sha256, None)? {
                    println!("Removed saved Recovery Kit {sha256} from this Home.");
                } else {
                    println!("No saved Recovery Kit found for {sha256}.");
                }
            } else {
                bail!("Specify --sha256 <digest> or --all.");
            }
        }
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reference {
    schema: String,
    kind: String,
    sha256: String,
    bytes: u64,
    principal_id: String,
    localhost_root: String,
    has_profile: bool,
    filename: String,
    capability: String,
}

#[derive(Deserialize)]
struct PeopleHeader {
    profile_authority_bundle: Option<std::collections::BTreeMap<String, serde::de::IgnoredAny>>,
}

#[derive(Deserialize, Default)]
struct IncludedHeader {
    #[serde(default)]
    people_identity: bool,
}

#[derive(Deserialize)]
struct Header {
    schema: String,
    principal_id: String,
    localhost_root: String,
    people_identity: Option<PeopleHeader>,
    #[serde(default)]
    included: IncludedHeader,
}

impl Header {
    fn has_profile(&self) -> bool {
        if self.schema == PASSWORD {
            self.included.people_identity
        } else {
            self.people_identity
                .as_ref()
                .is_some_and(|p| p.profile_authority_bundle.is_some())
        }
    }

    fn kind(&self) -> anyhow::Result<&'static str> {
        ensure!(
            !self.principal_id.is_empty()
                && self.principal_id.len() <= 4096
                && !self.localhost_root.is_empty()
                && self.localhost_root.len() <= 4096,
            "Recovery Kit account is missing"
        );
        match self.schema.as_str() {
            PLAIN => Ok("bundle"),
            PASSWORD => Ok("package"),
            _ => bail!("Select a full Recovery Kit archive."),
        }
    }
}

pub(crate) fn is_reference(value: &Value) -> bool {
    value["schema"].as_str() == Some(REFERENCE)
}

pub(crate) struct TransferPermit {
    _home_lock: File,
    budget: usize,
}

impl TransferPermit {
    pub(crate) fn file_budget(&self) -> usize {
        self.budget
    }
}

fn observed_memory(_dir: &Path) -> io::Result<HostMemory> {
    #[cfg(test)]
    if let Some(observed) = test_memory::get(_dir) {
        return observed.ok_or_else(|| io::Error::other("Unavailable test memory observation"));
    }
    observe_host_memory(std::env::consts::OS)
}

fn open_locked_transfer_dir(data_dir: &Path, exclusive: bool) -> anyhow::Result<Option<File>> {
    let dir_path = data_dir.join(DIRECTORY);
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(&dir_path)
    {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    validate_owner_only_directory(&dir_path, &file.metadata()?)?;
    if exclusive {
        file.try_lock()
            .context("Another process is using this Home's local Recovery Kit storage.")?;
    } else {
        file.try_lock_shared()
            .context("Another process is using this Home's local Recovery Kit storage.")?;
    }
    Ok(Some(file))
}

fn c_component(name: &str) -> io::Result<CString> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid Recovery Kit filename",
        ));
    }
    CString::new(name).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in filename"))
}

fn open_regular_at(dir: &File, filename: &str) -> anyhow::Result<File> {
    let name = c_component(filename)?;
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: `fd` was just returned as an open descriptor by `openat`.
    let file = unsafe { File::from_raw_fd(fd) };
    let metadata = file.metadata()?;
    ensure!(metadata.is_file(), "Select a regular Recovery Kit file.");
    validate_owner_only_regular_file(Path::new(filename), &metadata)
        .map_err(|_| anyhow::anyhow!("Local Recovery Kit storage needs owner-only access."))?;
    Ok(file)
}

fn read_dir_names_at(dir: &File) -> io::Result<Vec<String>> {
    let duplicate = unsafe { libc::fcntl(dir.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if duplicate < 0 {
        return Err(io::Error::last_os_error());
    }
    let stream = unsafe { libc::fdopendir(duplicate) };
    if stream.is_null() {
        let error = io::Error::last_os_error();
        unsafe { libc::close(duplicate) };
        return Err(error);
    }
    let mut names = Vec::new();
    loop {
        let entry = unsafe { libc::readdir(stream) };
        if entry.is_null() {
            break;
        }
        let raw_name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
        if raw_name != c"." && raw_name != c".." {
            if let Ok(text) = raw_name.to_str() {
                names.push(text.to_string());
            }
        }
    }
    unsafe { libc::closedir(stream) };
    Ok(names)
}

fn read_key_at(dir: &File) -> anyhow::Result<Zeroizing<[u8; 32]>> {
    let mut key = Zeroizing::new([0u8; 32]);
    let mut file = open_regular_at(dir, KEY_NAME)?;
    ensure!(
        file.metadata()?.len() == 32,
        "Invalid local Recovery Kit possession key."
    );
    file.read_exact(key.as_mut())?;
    Ok(key)
}

fn possession_at(dir: &File, hash: &[u8]) -> anyhow::Result<Hmac<Sha256>> {
    let key = read_key_at(dir)?;
    let mut mac = Hmac::new_from_slice(key.as_ref())?;
    mac.update(b"elastos.recovery-kit.local-possession/v1\0");
    mac.update(hash);
    Ok(mac)
}

fn unlink_owner_regular_at(dir: &File, filename: &str, missing_ok: bool) -> anyhow::Result<()> {
    let name = c_component(filename)?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe {
        libc::fstatat(
            dir.as_raw_fd(),
            name.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        let err = io::Error::last_os_error();
        if missing_ok && err.kind() == io::ErrorKind::NotFound {
            return Ok(());
        }
        return Err(err.into());
    }
    ensure!(
        (st.st_mode & libc::S_IFMT) == libc::S_IFREG,
        "Refusing to remove non-regular Recovery Kit file."
    );
    let euid = unsafe { libc::geteuid() };
    ensure!(
        st.st_uid == euid && (st.st_mode & 0o077) == 0,
        "Local Recovery Kit storage needs owner-only access."
    );
    if unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) } != 0 {
        let err = io::Error::last_os_error();
        if missing_ok && err.kind() == io::ErrorKind::NotFound {
            return Ok(());
        }
        return Err(err.into());
    }
    Ok(())
}

fn admit(dir: &Path) -> anyhow::Result<TransferPermit> {
    let home_lock = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(dir)?;
    validate_owner_only_directory(dir, &home_lock.metadata()?)?;
    home_lock
        .try_lock()
        .context("Another process is using this Home's local Recovery Kit storage.")?;
    let memory = observed_memory(dir)
        .context("Cannot measure memory available for a local Recovery Kit.")?;
    ensure!(
        matches!(
            memory.pressure,
            MemoryPressure::Normal | MemoryPressure::NotReported
        ),
        "Free memory on this Home and try the Recovery Kit again."
    );
    // One whole-message v1 decryption/validation at a time. Reserve room for
    // the gateway and allow for concurrent wire, JSON, AEAD and rollback data.
    let budget = memory
        .available
        .min(memory.total)
        .saturating_sub(256 * 1024 * 1024)
        / 64;
    Ok(TransferPermit {
        _home_lock: home_lock,
        budget: usize::try_from(budget)?,
    })
}

fn private_dir(data_dir: &Path) -> anyhow::Result<PathBuf> {
    let path = data_dir.join(DIRECTORY);
    validate_owner_only_directory(&path, &fs::symlink_metadata(&path)?).map_err(|_| {
        anyhow::anyhow!("The local Recovery Kit directory needs owner-only access.")
    })?;
    Ok(path)
}

fn open_regular(path: &Path, private: bool) -> anyhow::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    ensure!(metadata.is_file(), "Select a regular Recovery Kit file.");
    if private {
        validate_owner_only_regular_file(path, &metadata)
            .map_err(|_| anyhow::anyhow!("Local Recovery Kit storage needs owner-only access."))?;
    }
    Ok(file)
}

fn read_key(dir: &Path) -> anyhow::Result<Zeroizing<[u8; 32]>> {
    let mut key = Zeroizing::new([0u8; 32]);
    let mut file = open_regular(&dir.join(KEY_NAME), true)?;
    ensure!(
        file.metadata()?.len() == 32,
        "Invalid local Recovery Kit possession key."
    );
    file.read_exact(key.as_mut())?;
    Ok(key)
}

fn initialize(data_dir: &Path) -> anyhow::Result<PathBuf> {
    let dir = data_dir.join(DIRECTORY);
    ensure_owner_only_directory(&dir)?;
    let path = dir.join(KEY_NAME);
    if matches!(fs::symlink_metadata(&path), Err(e) if e.kind() == io::ErrorKind::NotFound) {
        let mut key = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.try_fill_bytes(key.as_mut())?;
        let mut staged = NamedTempFile::new_in(&dir)?;
        staged.write_all(key.as_ref())?;
        staged.as_file().sync_all()?;
        match staged.persist_noclobber(&path) {
            Ok(_) => File::open(&dir)?.sync_all()?,
            Err(e) if e.error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.error.into()),
        }
    }
    read_key(&dir)?;
    Ok(dir)
}

pub(crate) fn enable_export(data_dir: &Path) -> anyhow::Result<()> {
    let dir = initialize(data_dir)?;
    let marker = NamedTempFile::new_in(&dir)?;
    let digest = file_hash(marker.as_file())?;
    persist(&dir, marker, ENABLED, &digest)
}

pub(crate) fn export_available(data_dir: &Path) -> bool {
    private_dir(data_dir)
        .and_then(|dir| {
            let marker = open_regular(&dir.join(ENABLED), true)?;
            ensure!(
                marker.metadata()?.len() == 0,
                "Invalid local export setting."
            );
            read_key(&dir)
        })
        .is_ok()
}

pub(crate) fn begin_export(data_dir: &Path) -> anyhow::Result<TransferPermit> {
    ensure!(
        export_available(data_dir),
        "Enable local archive export on this Home first."
    );
    admit(&private_dir(data_dir)?)
}

fn possession(dir: &Path, hash: &[u8]) -> anyhow::Result<Hmac<Sha256>> {
    let key = read_key(dir)?;
    let mut mac = Hmac::new_from_slice(key.as_ref())?;
    mac.update(b"elastos.recovery-kit.local-possession/v1\0");
    mac.update(hash);
    Ok(mac)
}

fn descriptor(dir: &Path, header: Header, hash: &[u8], bytes: u64) -> anyhow::Result<Value> {
    let sha256 = hex::encode(hash);
    Ok(serde_json::to_value(Reference {
        schema: REFERENCE.into(),
        has_profile: header.has_profile(),
        kind: header.kind()?.into(),
        filename: format!("{sha256}.json"),
        sha256,
        bytes,
        principal_id: header.principal_id,
        localhost_root: header.localhost_root,
        capability: hex::encode(possession(dir, hash)?.finalize().into_bytes()),
    })?)
}

fn check_disk(dir: &Path, needed: u64) -> anyhow::Result<()> {
    let (_, available) = crate::install_transaction::disk_space(dir)?;
    Ok(elastos_common::require_free_space(
        available,
        needed.into(),
    )?)
}

fn fit(bytes: u64, permit: &TransferPermit) -> anyhow::Result<()> {
    ensure!(bytes > 0 && bytes <= permit.budget as u64,
        "This Home has too little available memory for this Recovery Kit. Free memory or stage the original file on a Home with more memory.");
    Ok(())
}

fn file_hash(mut file: &File) -> anyhow::Result<[u8; 32]> {
    file.rewind()?;
    let mut digest = Sha256::new();
    let bytes = file.metadata()?.len();
    let copied = io::copy(&mut (&mut file).take(bytes.saturating_add(1)), &mut digest)?;
    ensure!(
        copied == bytes,
        "The Recovery Kit changed while it was being read."
    );
    file.rewind()?;
    Ok(digest.finalize().into())
}

// Commit immutable files by content. An existing file must match in full.
// No input or previously stored archive is ever replaced.
fn persist(dir: &Path, staged: NamedTempFile, name: &str, digest: &[u8]) -> anyhow::Result<()> {
    let target = dir.join(name);
    let bytes = staged.as_file().metadata()?.len();
    staged.as_file().sync_all()?;
    match staged.persist_noclobber(&target) {
        Ok(_) => {}
        Err(e) if e.error.kind() == io::ErrorKind::AlreadyExists => {
            ensure!(
                {
                    let prior = open_regular(&target, true)?;
                    prior.metadata()?.len() == bytes && file_hash(&prior)? == digest
                },
                "A different private file already occupies this archive location."
            );
        }
        Err(e) => return Err(e.error.into()),
    }
    File::open(dir)?.sync_all()?;
    Ok(())
}

fn finish_staging(dir: &Path, staged: NamedTempFile, header: Header) -> anyhow::Result<Value> {
    let file = staged.as_file();
    let hash = file_hash(file)?;
    let reference = descriptor(dir, header, &hash, file.metadata()?.len())?;
    let name = reference["filename"]
        .as_str()
        .expect("generated archive filename");
    let mut small = NamedTempFile::new_in(dir)?;
    serde_json::to_writer(small.as_file_mut(), &reference)?;
    let small_hash = file_hash(small.as_file())?;
    persist(
        dir,
        small,
        &format!("{}.reference.json", hex::encode(hash)),
        &small_hash,
    )?;
    // Make the small reference durable first. A failure publishing the archive
    // can leave a reference to retry, without leaving a new complete backup
    // after a failed attempt to create its reference.
    persist(dir, staged, name, &hash)?;
    Ok(reference)
}

pub(crate) fn stage_file(data_dir: &Path, original: &Path) -> anyhow::Result<Value> {
    let source = open_regular(original, false).context("Cannot open the selected Recovery Kit.")?;
    let bytes = source.metadata()?.len();
    let dir = data_dir.join(DIRECTORY);
    ensure_owner_only_directory(&dir)?;
    let permit = admit(&dir)?;
    fit(bytes, &permit)?;
    check_disk(&dir, bytes)?;
    let mut staged = NamedTempFile::new_in(&dir)?;
    ensure!(
        io::copy(&mut source.take(bytes + 1), &mut staged)? == bytes,
        "The selected Recovery Kit changed. Stage it again."
    );
    staged.rewind()?;
    let header: Header = serde_json::from_reader(BufReader::new(staged.as_file()))?;
    header.kind()?;
    initialize(data_dir)?;
    finish_staging(&dir, staged, header)
}

pub(crate) fn open_reference(
    data_dir: &Path,
    value: &Value,
) -> anyhow::Result<(Value, TransferPermit)> {
    let fields = value
        .as_object()
        .context("Invalid Recovery Kit reference.")?;
    ensure!(
        fields.len() == 9
            && fields.iter().all(|(key, value)| match key.as_str() {
                "bytes" => value.is_u64(),
                "has_profile" => value.is_boolean(),
                "principal_id" | "localhost_root" =>
                    value.as_str().is_some_and(|s| s.len() <= 4096),
                "schema" | "kind" | "filename" | "sha256" | "capability" =>
                    value.as_str().is_some_and(|s| s.len() <= 96),
                _ => false,
            }),
        "Invalid Recovery Kit reference."
    );
    let reference = Reference::deserialize(value)
        .map_err(|_| anyhow::anyhow!("Invalid Recovery Kit reference."))?;
    ensure!(
        reference.schema == REFERENCE
            && reference.sha256.len() == 64
            && reference.capability.len() == 64,
        "Invalid Recovery Kit reference."
    );
    let hash: [u8; 32] = hex::decode(&reference.sha256)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("Invalid archive digest."))?;
    let filename = format!("{}.json", hex::encode(hash));
    ensure!(
        reference.filename == filename && hex::encode(hash) == reference.sha256,
        "Invalid archive filename."
    );
    let dir = private_dir(data_dir)?;
    possession(&dir, &hash)?
        .verify_slice(&hex::decode(&reference.capability)?)
        .map_err(|_| {
            anyhow::anyhow!(
                "Stage the original Recovery Kit on this Home before using its reference."
            )
        })?;
    let permit = admit(&dir)?;
    fit(reference.bytes, &permit)?;
    let file = open_regular(&dir.join(filename), true)?;
    ensure!(
        file.metadata()?.len() == reference.bytes,
        "The staged Recovery Kit has changed."
    );
    // The digest covers the same snapshot that is parsed. A concurrent file
    // replacement cannot substitute material after passkey approval.
    let mut bytes = Zeroizing::new(Vec::new());
    bytes.try_reserve_exact(usize::try_from(reference.bytes)? + 1)?;
    file.take(reference.bytes + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 == reference.bytes && Sha256::digest(&bytes).as_slice() == hash,
        "The staged Recovery Kit has changed."
    );
    let document: Value = serde_json::from_slice(&bytes)?;
    let expected = match reference.kind.as_str() {
        "bundle" => PLAIN,
        "package" => PASSWORD,
        _ => bail!("Invalid Recovery Kit kind."),
    };
    ensure!(
        Header::deserialize(&document)?.has_profile() == reference.has_profile
            && document["schema"].as_str() == Some(expected)
            && document["principal_id"].as_str() == Some(&reference.principal_id)
            && document["localhost_root"].as_str() == Some(&reference.localhost_root),
        "The Recovery Kit account or format does not match the reference."
    );
    Ok((document, permit))
}

struct Count(u64);
impl Write for Count {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0 = self
            .0
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| io::Error::other("Recovery Kit length overflow"))?;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(crate) fn save_export(
    data_dir: &Path,
    doc: &Value,
    permit: &TransferPermit,
) -> anyhow::Result<Value> {
    let dir = private_dir(data_dir)?;
    let header = Header::deserialize(doc)?;
    header.kind()?;
    let mut size = Count(0);
    serde_json::to_writer_pretty(&mut size, doc)?;
    fit(size.0, permit)?;
    check_disk(&dir, size.0)?;
    let mut staged = NamedTempFile::new_in(&dir)?;
    {
        let mut writer = BufWriter::new(staged.as_file_mut());
        serde_json::to_writer_pretty(&mut writer, doc)?;
        writer.flush()?;
    }
    finish_staging(&dir, staged, header)
}

pub(crate) fn validate_archive_sha256(sha256: &str) -> anyhow::Result<[u8; 32]> {
    ensure!(
        sha256.len() == 64
            && sha256
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "Invalid Recovery Kit archive identifier."
    );
    let raw = hex::decode(sha256).context("Invalid Recovery Kit archive identifier.")?;
    raw.try_into()
        .map_err(|_| anyhow::anyhow!("Invalid Recovery Kit archive identifier."))
}

fn read_verified_reference_at(
    dir: &File,
    ref_filename: &str,
    expected_sha256: &str,
) -> anyhow::Result<(Reference, [u8; 32])> {
    let file = open_regular_at(dir, ref_filename)?;
    let mut bytes = Vec::new();
    file.take((MAX_REFERENCE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= MAX_REFERENCE_BYTES,
        "Invalid Recovery Kit reference size."
    );
    let reference: Reference = serde_json::from_slice(&bytes)
        .map_err(|_| anyhow::anyhow!("Invalid Recovery Kit reference."))?;
    let hash = validate_archive_sha256(&reference.sha256)?;
    ensure!(
        reference.schema == REFERENCE
            && reference.sha256 == expected_sha256
            && reference.filename == format!("{expected_sha256}.json")
            && matches!(reference.kind.as_str(), "bundle" | "package")
            && reference.capability.len() == 64
            && !reference.principal_id.is_empty()
            && !reference.localhost_root.is_empty(),
        "Invalid Recovery Kit reference."
    );
    possession_at(dir, &hash)?
        .verify_slice(&hex::decode(&reference.capability)?)
        .map_err(|_| anyhow::anyhow!("Invalid Recovery Kit reference capability."))?;
    Ok((reference, hash))
}

fn matches_owner(reference: &Reference, filter: Option<(&str, &str)>) -> bool {
    filter.is_none_or(|(principal_id, localhost_root)| {
        reference.principal_id == principal_id && reference.localhost_root == localhost_root
    })
}

fn list_saved_archives_in_locked_dir(
    dir: &File,
    owner_filter: Option<(&str, &str)>,
) -> anyhow::Result<Vec<SavedLocalArchive>> {
    let mut out = Vec::new();
    for name in read_dir_names_at(dir)? {
        let Some(sha256) = name.strip_suffix(".reference.json") else {
            continue;
        };
        if validate_archive_sha256(sha256).is_err() {
            continue;
        }
        let Ok((reference, _)) = read_verified_reference_at(dir, &name, sha256) else {
            continue;
        };
        if !matches_owner(&reference, owner_filter) {
            continue;
        }
        let Ok(archive_file) = open_regular_at(dir, &reference.filename) else {
            continue;
        };
        let Ok(meta) = archive_file.metadata() else {
            continue;
        };
        out.push(SavedLocalArchive {
            folder: DIRECTORY,
            sha256: reference.sha256,
            filename: reference.filename,
            bytes: meta.len(),
            encrypted: reference.kind == "package",
            kind: reference.kind,
            has_profile: reference.has_profile,
            principal_id: reference.principal_id,
            localhost_root: reference.localhost_root,
        });
    }
    out.sort_by(|a, b| a.sha256.cmp(&b.sha256));
    Ok(out)
}

pub(crate) fn list_saved_archives(
    data_dir: &Path,
    owner_filter: Option<(&str, &str)>,
) -> anyhow::Result<Vec<SavedLocalArchive>> {
    let Some(dir) = open_locked_transfer_dir(data_dir, false)? else {
        return Ok(Vec::new());
    };
    list_saved_archives_in_locked_dir(&dir, owner_filter)
}

fn unlink_verified_archive_pair_at(
    dir: &File,
    sha256: &str,
    expected_owner: Option<(&str, &str)>,
) -> anyhow::Result<bool> {
    let ref_name = format!("{sha256}.reference.json");
    let (reference, _) = match read_verified_reference_at(dir, &ref_name, sha256) {
        Ok(verified) => verified,
        Err(err)
            if err
                .downcast_ref::<io::Error>()
                .is_some_and(|ioe| ioe.kind() == io::ErrorKind::NotFound) =>
        {
            return Ok(false);
        }
        Err(err) => return Err(err),
    };
    if !matches_owner(&reference, expected_owner) {
        // Treat another principal's digest identically to an absent digest to prevent probing.
        return Ok(false);
    }
    unlink_owner_regular_at(dir, &reference.filename, true)?;
    unlink_owner_regular_at(dir, &ref_name, false)?;
    Ok(true)
}

fn remove_saved_archive_in_locked_dir(
    dir: &File,
    sha256: &str,
    expected_owner: Option<(&str, &str)>,
) -> anyhow::Result<bool> {
    let removed = unlink_verified_archive_pair_at(dir, sha256, expected_owner)?;
    if removed {
        dir.sync_all()?;
    }
    Ok(removed)
}

pub(crate) fn remove_saved_archive(
    data_dir: &Path,
    sha256: &str,
    expected_owner: Option<(&str, &str)>,
) -> anyhow::Result<bool> {
    validate_archive_sha256(sha256)?;
    let Some(dir) = open_locked_transfer_dir(data_dir, true)? else {
        return Ok(false);
    };
    remove_saved_archive_in_locked_dir(&dir, sha256, expected_owner)
}

fn remove_all_saved_archives_in_locked_dir(
    dir: &File,
    expected_owner: Option<(&str, &str)>,
) -> anyhow::Result<usize> {
    let mut removed = 0usize;
    let mut candidate_shas = Vec::new();
    for name in read_dir_names_at(dir)? {
        let Some(sha256) = name.strip_suffix(".reference.json") else {
            continue;
        };
        if validate_archive_sha256(sha256).is_err() {
            continue;
        }
        let Ok((reference, _)) = read_verified_reference_at(dir, &name, sha256) else {
            continue;
        };
        if matches_owner(&reference, expected_owner) {
            candidate_shas.push(reference.sha256);
        }
    }
    candidate_shas.sort();
    for sha256 in candidate_shas {
        if unlink_verified_archive_pair_at(dir, &sha256, expected_owner)? {
            removed += 1;
        }
    }
    if removed > 0 {
        dir.sync_all()?;
    }
    Ok(removed)
}

pub(crate) fn remove_all_saved_archives(
    data_dir: &Path,
    expected_owner: Option<(&str, &str)>,
) -> anyhow::Result<usize> {
    let Some(dir) = open_locked_transfer_dir(data_dir, true)? else {
        return Ok(0);
    };
    remove_all_saved_archives_in_locked_dir(&dir, expected_owner)
}

#[cfg(test)]
mod dirfd_race_tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn dirfd_operations_resist_parent_rename_and_symlink_replacement() {
        let home = tempfile::tempdir().unwrap();
        let data_dir = home.path();
        enable_export(data_dir).unwrap();

        // Populate two archives in the genuine recovery-kit-transfer directory.
        let dir_path = data_dir.join(DIRECTORY);
        let decoy = home.path().join("decoy");
        fs::create_dir_all(&decoy).unwrap();
        fs::set_permissions(&decoy, fs::Permissions::from_mode(0o700)).unwrap();
        let digest_a = "a".repeat(64);
        let digest_b = "b".repeat(64);
        let write_pair = |target_dir: &Path, digest: &str, key_dir: &Path| {
            let payload = format!(r#"{{"schema":"{PLAIN}","digest":"{digest}"}}"#);
            let hash = hex::decode(digest).unwrap();
            let key = read_key(key_dir).unwrap();
            let mut mac = Hmac::<Sha256>::new_from_slice(key.as_ref()).unwrap();
            mac.update(b"elastos.recovery-kit.local-possession/v1\0");
            mac.update(&hash);
            let cap = hex::encode(mac.finalize().into_bytes());
            let ref_doc = serde_json::json!({
                "schema": REFERENCE,
                "kind": "bundle",
                "sha256": digest,
                "bytes": payload.len(),
                "principal_id": "person:test",
                "localhost_root": "localhost://test",
                "has_profile": true,
                "filename": format!("{digest}.json"),
                "capability": cap,
            });
            let data_path = target_dir.join(format!("{digest}.json"));
            let ref_path = target_dir.join(format!("{digest}.reference.json"));
            fs::write(&data_path, payload).unwrap();
            fs::write(&ref_path, ref_doc.to_string()).unwrap();
            fs::set_permissions(&data_path, fs::Permissions::from_mode(0o600)).unwrap();
            fs::set_permissions(&ref_path, fs::Permissions::from_mode(0o600)).unwrap();
        };
        write_pair(&dir_path, &digest_a, &dir_path);
        write_pair(&dir_path, &digest_b, &dir_path);
        // Mirror identical digests into a symlink-targeted decoy directory.
        write_pair(&decoy, &digest_a, &dir_path);
        write_pair(&decoy, &digest_b, &dir_path);

        // Lock genuine directory fd BEFORE simulating an external rename+symlink swap.
        let shared_fd = open_locked_transfer_dir(data_dir, false).unwrap().unwrap();
        let moved = home.path().join("moved-transfer");
        fs::rename(&dir_path, &moved).unwrap();
        symlink(&decoy, &dir_path).unwrap();

        // Public path-opening calls now see the symlink and must refuse fail-closed.
        assert!(list_saved_archives(data_dir, None).is_err());
        assert!(remove_saved_archive(data_dir, &digest_a, None).is_err());
        assert!(remove_all_saved_archives(data_dir, None).is_err());
        assert!(decoy.join(format!("{digest_a}.json")).exists());
        assert!(decoy.join(format!("{digest_b}.json")).exists());

        // Operations bound to the original locked fd operate strictly inside `moved`, leaving `decoy` untouched.
        let listed = list_saved_archives_in_locked_dir(&shared_fd, None).unwrap();
        assert_eq!(listed.len(), 2);
        drop(shared_fd);

        // Re-lock `moved` via an open dirfd directly (simulating rename after exclusive open).
        let excl_fd = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(&moved)
            .unwrap();
        excl_fd.try_lock().unwrap();
        assert!(remove_saved_archive_in_locked_dir(&excl_fd, &digest_a, None).unwrap());
        assert!(!moved.join(format!("{digest_a}.json")).exists());
        assert!(decoy.join(format!("{digest_a}.json")).exists());
        assert_eq!(
            remove_all_saved_archives_in_locked_dir(&excl_fd, None).unwrap(),
            1
        );
        assert!(!moved.join(format!("{digest_b}.json")).exists());
        assert!(decoy.join(format!("{digest_b}.json")).exists());
    }
}

#[cfg(test)]
pub(crate) mod test_memory {
    use super::*;
    use std::collections::HashMap;
    use std::sync::{LazyLock, Mutex};
    static OBSERVED: LazyLock<Mutex<HashMap<PathBuf, Option<HostMemory>>>> =
        LazyLock::new(Default::default);

    pub(crate) struct Guard(PathBuf);

    pub(crate) fn set(data_dir: &Path, observed: Option<HostMemory>) -> Guard {
        let dir = data_dir.join(DIRECTORY);
        assert!(OBSERVED
            .lock()
            .unwrap()
            .insert(dir.clone(), observed)
            .is_none());
        Guard(dir)
    }

    pub(super) fn get(dir: &Path) -> Option<Option<HostMemory>> {
        OBSERVED.lock().unwrap().get(dir).copied()
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            OBSERVED.lock().unwrap().remove(&self.0);
        }
    }
}
