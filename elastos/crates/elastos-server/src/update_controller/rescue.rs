use std::fs::{self, File};
use std::path::{Path, PathBuf};

use anyhow::Result;

use crate::host_lock::FileLock;

#[cfg(test)]
use super::acquire_lease;
use super::{
    check_controller_directory, open_lease_file, path_present, read_private_json, status,
    UpdateRequest, ACTIVE_REQUEST, DIRECTORY, REQUEST,
};

/// Guard held over `controller.lock` while offline installer rescue aborts an
/// abandoned pre-activation update transaction.
pub(crate) struct AbandonedPreActivationRescueGuard {
    _lease: FileLock,
    active_request_path: PathBuf,
    request_id: String,
}

impl AbandonedPreActivationRescueGuard {
    pub(crate) fn clear(self) -> Result<()> {
        if path_present(&self.active_request_path)?
            && read_private_json::<UpdateRequest>(&self.active_request_path)?.id == self.request_id
        {
            fs::remove_file(&self.active_request_path)?;
            File::open(self.active_request_path.parent().unwrap())?.sync_all()?;
        }
        Ok(())
    }
}

pub(crate) fn try_lock_abandoned_pre_activation_request(
    data_dir: &Path,
    id: &str,
) -> Result<Option<AbandonedPreActivationRescueGuard>> {
    let dir = data_dir.join(DIRECTORY);
    if !path_present(&dir)? {
        return Ok(None);
    }
    check_controller_directory(&dir)?;
    let Some(lease) = try_acquire_lease_if_unheld(&dir)? else {
        return Ok(None);
    };
    let active = dir.join(ACTIVE_REQUEST);
    if status(data_dir)?.is_none()
        && !path_present(&dir.join(REQUEST))?
        && path_present(&active)?
        && read_private_json::<UpdateRequest>(&active)?.id == id
    {
        Ok(Some(AbandonedPreActivationRescueGuard {
            _lease: lease,
            active_request_path: active,
            request_id: id.to_owned(),
        }))
    } else {
        Ok(None)
    }
}

#[cfg(test)]
pub(crate) fn acquire_controller_lease_for_test(data_dir: &Path) -> Result<FileLock> {
    let dir = data_dir.join(DIRECTORY);
    check_controller_directory(&dir)?;
    acquire_lease(&dir)
}

fn try_acquire_lease_if_unheld(directory: &Path) -> Result<Option<FileLock>> {
    let file = open_lease_file(directory)?;
    match FileLock::try_exclusive(file) {
        Ok(lock) => Ok(Some(lock)),
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => Ok(None),
        Err(error) => Err(error.into()),
    }
}
