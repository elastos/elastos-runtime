//! Background startup pinning for the deployment's default custody pool.
//!
//! Runtime owns automatic discovery, signed descriptor verification, and startup
//! pinning of the shipped default custody pool whenever a Home has no custom,
//! served, or known pool configured — yielding when protected content is off,
//! auto-connect is disabled, or an isolated Home lacks an explicit
//! `ELASTOS_DEFAULT_CUSTODY_POOL_ADDRESS` override. Automatic pinning never
//! publishes content or enrolls the Home as a custody host; it tracks startup
//! progress (`DefaultPoolStartupState`) so apps reflect Runtime's state directly
//! instead of running independent retry loops.
//!
//! `POST /api/protected-content/default-pool/connect` remains the explicit
//! admin passkey-gated path for manual reconnect or expired-pool renewal.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use elastos_runtime::provider::ProviderRegistry;

use crate::collaboration_release_network::is_isolated;
use crate::protected_content_config::{
    configured_or_default_custody_pool_address, custom_custody_pool_configured,
    ensure_default_custody_pool, DEFAULT_CUSTODY_POOL_ADDRESS_ENV,
};
use crate::protected_content_runtime::protected_content_enabled;

pub(crate) const DISABLE_DEFAULT_CUSTODY_POOL_AUTOCONNECT_ENV: &str =
    "ELASTOS_DISABLE_DEFAULT_CUSTODY_POOL_AUTOCONNECT";

const STARTUP_RETRY_DELAYS_SECS: &[u64] = &[1, 2, 4, 8, 15, 30];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefaultPoolStartupState {
    Inactive,
    Connecting,
    Connected,
    Failed,
}

impl DefaultPoolStartupState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Inactive => "inactive",
            Self::Connecting => "connecting",
            Self::Connected => "connected",
            Self::Failed => "failed",
        }
    }
}

fn startup_states() -> &'static Mutex<HashMap<PathBuf, DefaultPoolStartupState>> {
    static STATES: OnceLock<Mutex<HashMap<PathBuf, DefaultPoolStartupState>>> = OnceLock::new();
    STATES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn set_startup_state(data_dir: &Path, state: DefaultPoolStartupState) {
    if let Ok(mut guard) = startup_states().lock() {
        guard.insert(data_dir.to_path_buf(), state);
    }
}

pub fn default_pool_startup_state(data_dir: &Path) -> DefaultPoolStartupState {
    startup_states()
        .lock()
        .ok()
        .and_then(|guard| guard.get(data_dir).copied())
        .unwrap_or(DefaultPoolStartupState::Inactive)
}

fn is_truthy_env(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes"
    )
}

fn now_ts() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn select_autoconnect_candidate(
    protected_enabled: bool,
    isolated: bool,
    custom_configured: bool,
    getenv: impl Fn(&str) -> Result<String, std::env::VarError>,
    default_address: impl FnOnce() -> Option<String>,
) -> Option<String> {
    if !protected_enabled || custom_configured {
        return None;
    }
    if getenv(DISABLE_DEFAULT_CUSTODY_POOL_AUTOCONNECT_ENV)
        .ok()
        .is_some_and(|value| is_truthy_env(&value))
    {
        return None;
    }
    if let Some(explicit) = getenv(DEFAULT_CUSTODY_POOL_ADDRESS_ENV)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
    {
        return Some(explicit);
    }
    if isolated {
        return None;
    }
    default_address()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

pub(crate) fn default_custody_pool_autoconnect_candidate(data_dir: &Path) -> Option<String> {
    default_custody_pool_autoconnect_candidate_with_env(data_dir, |key| std::env::var(key))
}

fn default_custody_pool_autoconnect_candidate_with_env(
    data_dir: &Path,
    getenv: impl Fn(&str) -> Result<String, std::env::VarError>,
) -> Option<String> {
    let protected_enabled = protected_content_enabled(data_dir);
    if !protected_enabled {
        return None;
    }
    let custom_configured = custom_custody_pool_configured(data_dir).unwrap_or(true);
    let isolated = is_isolated(data_dir);
    select_autoconnect_candidate(
        protected_enabled,
        isolated,
        custom_configured,
        getenv,
        configured_or_default_custody_pool_address,
    )
}

pub fn maybe_spawn_default_custody_pool_autoconnect(
    data_dir: PathBuf,
    registry: Arc<ProviderRegistry>,
) {
    let Some(candidate) = default_custody_pool_autoconnect_candidate(&data_dir) else {
        set_startup_state(&data_dir, DefaultPoolStartupState::Inactive);
        return;
    };
    set_startup_state(&data_dir, DefaultPoolStartupState::Connecting);
    tokio::spawn(async move {
        let total_attempts = STARTUP_RETRY_DELAYS_SECS.len();
        for (idx, delay_secs) in STARTUP_RETRY_DELAYS_SECS.iter().enumerate() {
            tokio::time::sleep(Duration::from_secs(*delay_secs)).await;
            match custom_custody_pool_configured(&data_dir) {
                Ok(true) => {
                    set_startup_state(&data_dir, DefaultPoolStartupState::Connected);
                    tracing::debug!(
                        "Skipping default custody pool auto-connect: custody pool already configured"
                    );
                    return;
                }
                Ok(false) => {}
                Err(error) => {
                    set_startup_state(&data_dir, DefaultPoolStartupState::Failed);
                    tracing::warn!(
                        error = %format!("{error:#}"),
                        "Could not read custody pool state before auto-connect; aborting"
                    );
                    return;
                }
            }
            let write = crate::custody_consent::lock_custody_writes().await;
            match ensure_default_custody_pool(
                &write,
                &data_dir,
                registry.clone(),
                Some(&candidate),
                now_ts(),
            )
            .await
            {
                Ok(true) => {
                    set_startup_state(&data_dir, DefaultPoolStartupState::Connected);
                    tracing::info!("Default custody pool connected at startup");
                    return;
                }
                Ok(false) => {
                    let next = if custom_custody_pool_configured(&data_dir).unwrap_or(false) {
                        DefaultPoolStartupState::Connected
                    } else {
                        DefaultPoolStartupState::Inactive
                    };
                    set_startup_state(&data_dir, next);
                    tracing::debug!(
                        "Default custody pool auto-connect yielded (disabled or already configured)"
                    );
                    return;
                }
                Err(error) => {
                    drop(write);
                    if idx + 1 == total_attempts {
                        set_startup_state(&data_dir, DefaultPoolStartupState::Failed);
                        tracing::warn!(
                            attempts = total_attempts,
                            error = %format!("{error:#}"),
                            "Default custody pool auto-connect did not succeed after retries"
                        );
                    } else {
                        tracing::debug!(
                            attempt = idx + 1,
                            attempts = total_attempts,
                            error = %format!("{error:#}"),
                            "Default custody pool auto-connect attempt failed; retrying"
                        );
                    }
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use tempfile::TempDir;

    fn env_from<'a>(
        pairs: &'a [(&'a str, &'a str)],
    ) -> impl Fn(&str) -> Result<String, std::env::VarError> + 'a {
        let map: HashMap<&'a str, &'a str> = pairs.iter().copied().collect();
        move |key| {
            map.get(key)
                .map(|value| (*value).to_string())
                .ok_or(std::env::VarError::NotPresent)
        }
    }

    #[test]
    fn disabled_env_skips_autoconnect() {
        assert_eq!(
            select_autoconnect_candidate(
                true,
                false,
                false,
                env_from(&[(DISABLE_DEFAULT_CUSTODY_POOL_AUTOCONNECT_ENV, "1")]),
                || Some("elastos-pool:default".into()),
            ),
            None
        );
        assert_eq!(
            select_autoconnect_candidate(
                true,
                false,
                false,
                env_from(&[(DISABLE_DEFAULT_CUSTODY_POOL_AUTOCONNECT_ENV, "true")]),
                || Some("elastos-pool:default".into()),
            ),
            None
        );
    }

    #[test]
    fn isolated_home_without_explicit_pool_skips_autoconnect() {
        let dir = TempDir::new().unwrap();
        std::fs::write(
            dir.path()
                .join(crate::collaboration_release_network::COLLABORATION_ISOLATED_MARKER_FILE),
            "",
        )
        .unwrap();
        assert_eq!(
            default_custody_pool_autoconnect_candidate_with_env(dir.path(), env_from(&[])),
            None
        );
    }

    #[test]
    fn isolated_home_with_explicit_pool_uses_override() {
        let dir = TempDir::new().unwrap();
        std::fs::write(
            dir.path()
                .join(crate::collaboration_release_network::COLLABORATION_ISOLATED_MARKER_FILE),
            "",
        )
        .unwrap();
        assert_eq!(
            default_custody_pool_autoconnect_candidate_with_env(
                dir.path(),
                env_from(&[(
                    DEFAULT_CUSTODY_POOL_ADDRESS_ENV,
                    "  elastos-pool:local-test  "
                )]),
            ),
            Some("elastos-pool:local-test".into())
        );
    }

    #[test]
    fn non_isolated_home_with_no_pool_returns_default() {
        let dir = TempDir::new().unwrap();
        let candidate =
            default_custody_pool_autoconnect_candidate_with_env(dir.path(), env_from(&[]));
        assert_eq!(candidate, configured_or_default_custody_pool_address());
        assert!(candidate.is_some());
    }

    #[test]
    fn protected_content_disabled_returns_none() {
        let dir = TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("config.toml"),
            "protected_content = false\n",
        )
        .unwrap();
        assert_eq!(
            default_custody_pool_autoconnect_candidate_with_env(
                dir.path(),
                env_from(&[(DEFAULT_CUSTODY_POOL_ADDRESS_ENV, "elastos-pool:local-test")]),
            ),
            None
        );
    }

    #[test]
    fn existing_custom_or_known_pool_yields() {
        assert_eq!(
            select_autoconnect_candidate(
                true,
                false,
                true,
                env_from(&[(DEFAULT_CUSTODY_POOL_ADDRESS_ENV, "elastos-pool:local-test")]),
                || Some("elastos-pool:default".into()),
            ),
            None
        );
    }

    #[test]
    fn startup_state_defaults_inactive_and_updates() {
        let dir = TempDir::new().unwrap();
        assert_eq!(
            default_pool_startup_state(dir.path()),
            DefaultPoolStartupState::Inactive
        );
        set_startup_state(dir.path(), DefaultPoolStartupState::Connecting);
        assert_eq!(
            default_pool_startup_state(dir.path()).as_str(),
            "connecting"
        );
        set_startup_state(dir.path(), DefaultPoolStartupState::Connected);
        assert_eq!(default_pool_startup_state(dir.path()).as_str(), "connected");
        set_startup_state(dir.path(), DefaultPoolStartupState::Failed);
        assert_eq!(default_pool_startup_state(dir.path()).as_str(), "failed");
    }
}
