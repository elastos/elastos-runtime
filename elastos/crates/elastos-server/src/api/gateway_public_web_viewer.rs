//! Opt-in public HTTPS front door for read-only protected-content viewers.
//!
//! The gateway owns web authentication and admission control. The injected
//! backend owns ownership checks and Carrier-based retrieval from custody
//! holders. Session keys and clear content never cross those ownership lines.

use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Query, State};
use axum::http::header::{
    ACCEPT_RANGES, AUTHORIZATION, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE,
    ORIGIN, RANGE, VARY, WWW_AUTHENTICATE,
};
#[cfg(test)]
use axum::http::Method;
use axum::http::{HeaderMap, HeaderValue, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use futures_util::Stream;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::Sha256;
use zeroize::Zeroizing;

pub use super::gateway_public_web_viewer_item::{
    ViewerChainAsset, ViewerContentDescription, ViewerItemRef, ViewerRendition,
};

#[path = "gateway_public_web_viewer_error.rs"]
mod error;
#[path = "gateway_public_web_viewer_siwe.rs"]
mod siwe;

pub use error::PublicWebViewerError;
pub(crate) use error::{backend_failure, backend_step};
use siwe::*;

type HmacSha256 = Hmac<Sha256>;

const MAX_NONCE_TTL_SECS: u64 = 600;
/// A custody session lasts at most one viewing session.
const MAX_SESSION_TTL_SECS: u64 = elastos_protected_content_contracts::VIEWING_SESSION_MAX_SECS;
/// Login sessions (`session.v1`) outlive a custody session: they only let
/// the wallet prepare, and every open still needs the wallet's own rights
/// signature. Twice a viewing session means the login is still valid when a
/// session ends, so continuing asks for one signature, not two.
const MAX_LOGIN_SESSION_TTL_SECS: u64 =
    2 * elastos_protected_content_contracts::VIEWING_SESSION_MAX_SECS;
const _: () = assert!(MAX_LOGIN_SESSION_TTL_SECS >= MAX_SESSION_TTL_SECS);
const MAX_PENDING_NONCES: usize = 4096;
const MAX_MESSAGE_BYTES: usize = 4096;
const MAX_TOKEN_BYTES: usize = 4096;
const MAX_MINT_ID_BYTES: usize = 256;
const MAX_STAGING_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_SINGLE_READ_RESERVATION_BYTES: u64 = 4 * 1024 * 1024;
const MAX_CONCURRENT_STREAMS: usize = 4096;
const MAX_REQUESTS_PER_MIN: u32 = 1_000_000;
const MAX_ALLOWED_ORIGINS: usize = 32;
const SIWE_STATEMENT: &str = "Authorize read-only protected content access.";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PublicWebViewerConfig {
    pub enabled: bool,
    pub allowed_web_origins: Vec<String>,
    pub siwe_domain: String,
    pub expected_chain_id: u64,
    pub nonce_ttl_secs: u64,
    pub max_pending_nonces: usize,
    pub per_ip_max_pending_nonces: usize,
    pub session_ttl_secs: u64,
    pub login_session_ttl_secs: u64,
    pub global_max_concurrent_streams: usize,
    pub per_ip_max_concurrent_streams: usize,
    pub per_wallet_max_concurrent_streams: usize,
    pub per_ip_requests_per_min: u32,
    pub per_wallet_requests_per_min: u32,
    pub max_temp_staging_bytes: u64,
    pub trust_forwarded_for: bool,
}

impl Default for PublicWebViewerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            allowed_web_origins: Vec::new(),
            siwe_domain: "base.ela.city".to_string(),
            expected_chain_id: 8453,
            nonce_ttl_secs: 300,
            max_pending_nonces: 4096,
            per_ip_max_pending_nonces: 8,
            session_ttl_secs: MAX_SESSION_TTL_SECS,
            login_session_ttl_secs: MAX_LOGIN_SESSION_TTL_SECS,
            global_max_concurrent_streams: 64,
            per_ip_max_concurrent_streams: 8,
            per_wallet_max_concurrent_streams: 4,
            per_ip_requests_per_min: 120,
            per_wallet_requests_per_min: 60,
            max_temp_staging_bytes: 64 * 1024 * 1024,
            trust_forwarded_for: false,
        }
    }
}

impl PublicWebViewerConfig {
    pub(crate) fn validate(&self) -> Result<(), PublicWebViewerError> {
        if self.enabled && self.allowed_web_origins.is_empty() {
            return Err(PublicWebViewerError::InvalidConfig(
                "enabled viewer requires an origin allowlist",
            ));
        }
        if self.siwe_domain.is_empty()
            || self.siwe_domain.len() > 253
            || self.siwe_domain.contains(['/', '\\', '\r', '\n', ' '])
        {
            return Err(PublicWebViewerError::InvalidConfig("invalid SIWE domain"));
        }
        if self.allowed_web_origins.len() > MAX_ALLOWED_ORIGINS {
            return Err(PublicWebViewerError::InvalidConfig(
                "origin allowlist is outside the safe range",
            ));
        }
        for origin in &self.allowed_web_origins {
            validate_configured_origin(origin)?;
            let parsed = url::Url::parse(origin)
                .map_err(|_| PublicWebViewerError::InvalidConfig("origin is not a URL"))?;
            let authority = &parsed[url::Position::BeforeHost..url::Position::AfterPort];
            if authority != self.siwe_domain {
                return Err(PublicWebViewerError::InvalidConfig(
                    "SIWE domain must equal each allowed origin authority",
                ));
            }
        }
        if !(1..=MAX_NONCE_TTL_SECS).contains(&self.nonce_ttl_secs) {
            return Err(PublicWebViewerError::InvalidConfig(
                "nonce TTL is outside the safe range",
            ));
        }
        if !(1..=MAX_PENDING_NONCES).contains(&self.max_pending_nonces) {
            return Err(PublicWebViewerError::InvalidConfig(
                "pending nonce cap is outside the safe range",
            ));
        }
        if !(1..=MAX_PENDING_NONCES).contains(&self.per_ip_max_pending_nonces) {
            return Err(PublicWebViewerError::InvalidConfig(
                "per-IP pending nonce cap is outside the safe range",
            ));
        }
        if !(1..=MAX_SESSION_TTL_SECS).contains(&self.session_ttl_secs) {
            return Err(PublicWebViewerError::InvalidConfig(
                "session TTL is outside the safe range",
            ));
        }
        if !(1..=MAX_LOGIN_SESSION_TTL_SECS).contains(&self.login_session_ttl_secs) {
            return Err(PublicWebViewerError::InvalidConfig(
                "login session TTL is outside the safe range",
            ));
        }
        if self.expected_chain_id == 0
            || !(1..=MAX_CONCURRENT_STREAMS).contains(&self.global_max_concurrent_streams)
            || !(1..=MAX_CONCURRENT_STREAMS).contains(&self.per_ip_max_concurrent_streams)
            || !(1..=MAX_CONCURRENT_STREAMS).contains(&self.per_wallet_max_concurrent_streams)
            || !(1..=MAX_REQUESTS_PER_MIN).contains(&self.per_ip_requests_per_min)
            || !(1..=MAX_REQUESTS_PER_MIN).contains(&self.per_wallet_requests_per_min)
            || !(1..=MAX_STAGING_BYTES).contains(&self.max_temp_staging_bytes)
        {
            return Err(PublicWebViewerError::InvalidConfig(
                "viewer limits must be positive and bounded",
            ));
        }
        Ok(())
    }
}

fn validate_configured_origin(origin: &str) -> Result<(), PublicWebViewerError> {
    if origin == "*" || origin.contains('*') || origin.len() > 512 {
        return Err(PublicWebViewerError::InvalidConfig(
            "wildcard origins are forbidden",
        ));
    }
    let parsed = url::Url::parse(origin)
        .map_err(|_| PublicWebViewerError::InvalidConfig("origin is not a URL"))?;
    let canonical = parsed.origin().ascii_serialization();
    if canonical != origin
        || parsed.path() != "/"
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err(PublicWebViewerError::InvalidConfig(
            "origin must contain only scheme and authority",
        ));
    }
    if parsed.scheme() == "https" {
        return Ok(());
    }
    let local_http = parsed.scheme() == "http"
        && matches!(parsed.host_str(), Some("127.0.0.1" | "localhost"))
        && parsed.port().is_some();
    if local_http {
        Ok(())
    } else {
        Err(PublicWebViewerError::InvalidConfig(
            "origins require HTTPS except explicit loopback development ports",
        ))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ByteRange {
    FromTo { start: u64, end_inclusive: u64 },
    From { start: u64 },
    Suffix { length: u64 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MediaRequest {
    Media {
        range: Option<ByteRange>,
        max_bytes: u64,
    },
    ObjectChunk {
        chunk_index: u64,
        max_bytes: u64,
    },
}

impl MediaRequest {
    pub fn max_bytes(&self) -> u64 {
        match self {
            Self::Media { max_bytes, .. } | Self::ObjectChunk { max_bytes, .. } => *max_bytes,
        }
    }
}

#[derive(Clone, Debug)]
pub struct StagedChunk {
    pub bytes: Bytes,
    pub content_type: String,
    pub total_len: Option<u64>,
    pub range_start: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CustodyPartRequest {
    MediaInit { rendition: Option<u8> },
    MediaSegment { index: u32, rendition: Option<u8> },
    ObjectChunk { chunk_index: u32 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustodyPrepareResult {
    pub prepare_id: String,
    pub signing_message: String,
    pub expires_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustodyOpenResult {
    pub wallet: String,
    pub mint_id: String,
    pub viewer_handle: String,
    pub expires_at: u64,
    pub content_kind: String,
    pub part_count: u32,
    pub content: ViewerContentDescription,
}

/// Capacity for prepared-but-unopened custody viewers: overall and per wallet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingLimits {
    pub total: usize,
    pub per_wallet: usize,
}

/// The wallet, and optional mint, a verified viewer session is bound to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CustodySessionScope<'a> {
    pub wallet: &'a str,
    pub mint_id: Option<&'a str>,
}

impl CustodySessionScope<'_> {
    /// True when this session may act for `wallet` on `mint_id`.
    pub fn covers(&self, wallet: &str, mint_id: &str) -> bool {
        self.wallet == wallet
            && self
                .mint_id
                .is_none_or(|scoped| scoped.eq_ignore_ascii_case(mint_id))
    }
}

#[async_trait::async_trait]
pub trait PublicWebViewerBackend: Send + Sync {
    async fn verify_erc_ownership(
        &self,
        wallet: &str,
        mint_id: &str,
    ) -> Result<bool, PublicWebViewerError>;

    /// Returns at most `range_or_part.max_bytes()` clear bytes. Implementations
    /// retrieve quorum content over private Runtime/Carrier routes and do not
    /// expose custody topology to this HTTP layer.
    async fn fetch_media_part(
        &self,
        wallet: &str,
        mint_id: &str,
        range_or_part: MediaRequest,
    ) -> Result<StagedChunk, PublicWebViewerError>;

    async fn resolve_custody_mint(
        &self,
        _scope: CustodySessionScope<'_>,
        _asset: &ViewerChainAsset,
        _expected_chain_id: u64,
        _now: u64,
    ) -> Result<String, PublicWebViewerError> {
        Err(PublicWebViewerError::NotFound)
    }

    async fn prepare_custody_viewer(
        &self,
        _wallet: &str,
        _mint_id: &str,
        _now: u64,
        _session_ttl_secs: u64,
        _expected_chain_id: u64,
        _limits: PendingLimits,
    ) -> Result<CustodyPrepareResult, PublicWebViewerError> {
        Err(PublicWebViewerError::Backend)
    }

    /// `session` is the verified viewer session the caller presented. An
    /// implementation refuses a pending prepare that belongs to another
    /// wallet, or to another mint when the session is mint-scoped, before
    /// it releases anything.
    async fn open_custody_viewer(
        &self,
        _prepare_id: &str,
        _signature: &str,
        _session: CustodySessionScope<'_>,
        _now: u64,
    ) -> Result<CustodyOpenResult, PublicWebViewerError> {
        Err(PublicWebViewerError::Backend)
    }

    async fn read_custody_viewer(
        &self,
        _wallet: &str,
        _mint_id: &str,
        _viewer_handle: &str,
        _part: CustodyPartRequest,
        _max_bytes: u64,
        _now: u64,
    ) -> Result<StagedChunk, PublicWebViewerError> {
        Err(PublicWebViewerError::Backend)
    }

    async fn close_custody_viewer(
        &self,
        _wallet: &str,
        _mint_id: &str,
        _viewer_handle: &str,
    ) -> Result<(), PublicWebViewerError> {
        Err(PublicWebViewerError::Backend)
    }
}

struct SessionKey(Zeroizing<[u8; 32]>);

struct PendingNonce {
    ip: IpAddr,
    wallet: String,
    mint_id: Option<String>,
    origin: String,
    message: String,
    issued_at: u64,
    expires_at: u64,
}

#[derive(Default)]
struct NonceStore {
    entries: HashMap<String, PendingNonce>,
    order: VecDeque<String>,
    per_ip: HashMap<IpAddr, usize>,
}

impl NonceStore {
    fn remove(&mut self, nonce: &str) -> Option<PendingNonce> {
        let pending = self.entries.remove(nonce)?;
        decrement_count(&mut self.per_ip, &pending.ip);
        Some(pending)
    }
}

#[derive(Default)]
struct RateStore {
    minute: u64,
    ips: HashMap<IpAddr, u32>,
    wallets: HashMap<String, u32>,
    /// SIWE challenge/verify budget, kept apart from the playback budgets so
    /// unauthenticated login traffic cannot spend them.
    preauth_ips: HashMap<IpAddr, u32>,
    /// `/custody/close` allowance, kept apart from every playback budget so
    /// releasing a session is never refused because playback is saturated.
    close_ips: HashMap<IpAddr, u32>,
    close_wallets: HashMap<String, u32>,
}

impl RateStore {
    fn roll(&mut self, minute: u64) {
        if self.minute != minute {
            self.minute = minute;
            self.ips.clear();
            self.wallets.clear();
            self.preauth_ips.clear();
            self.close_ips.clear();
            self.close_wallets.clear();
        }
    }
}

/// One per-minute counter: refuses at `limit`, and refuses a new key once
/// `max_keys` distinct keys are tracked this minute.
fn charge_minute<Key: Eq + std::hash::Hash + Clone>(
    counts: &mut HashMap<Key, u32>,
    key: &Key,
    limit: u32,
    max_keys: usize,
    now: u64,
) -> Result<(), PublicWebViewerError> {
    let count = counts.get(key).copied().unwrap_or(0);
    if count >= limit || (!counts.contains_key(key) && counts.len() >= max_keys) {
        return Err(PublicWebViewerError::TooManyRequests(60 - now % 60));
    }
    counts.insert(key.clone(), count + 1);
    Ok(())
}

#[derive(Default)]
struct ConcurrentStore {
    global: usize,
    ips: HashMap<IpAddr, usize>,
    wallets: HashMap<String, usize>,
}

type Clock = dyn Fn() -> u64 + Send + Sync;

struct ViewerState {
    config: PublicWebViewerConfig,
    backend: Arc<dyn PublicWebViewerBackend>,
    key: SessionKey,
    key_epoch: u64,
    nonces: Mutex<NonceStore>,
    rates: Mutex<RateStore>,
    concurrent: Mutex<ConcurrentStore>,
    staged_bytes: AtomicU64,
    now: Arc<Clock>,
}

impl ViewerState {
    fn new(
        config: PublicWebViewerConfig,
        backend: Arc<dyn PublicWebViewerBackend>,
        now: Arc<Clock>,
    ) -> Result<Arc<Self>, PublicWebViewerError> {
        config.validate()?;
        let mut key = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(key.as_mut());
        let mut epoch_bytes = [0u8; 8];
        OsRng.fill_bytes(&mut epoch_bytes);
        Ok(Arc::new(Self {
            config,
            backend,
            key: SessionKey(key),
            key_epoch: u64::from_le_bytes(epoch_bytes),
            nonces: Mutex::new(NonceStore::default()),
            rates: Mutex::new(RateStore::default()),
            concurrent: Mutex::new(ConcurrentStore::default()),
            staged_bytes: AtomicU64::new(0),
            now,
        }))
    }

    fn now(&self) -> u64 {
        (self.now)()
    }

    fn check_ip_rate(&self, ip: IpAddr) -> Result<(), PublicWebViewerError> {
        let now = self.now();
        let mut rates = self.rates.lock().map_err(backend_step("rate limiter"))?;
        rates.roll(now / 60);
        charge_minute(
            &mut rates.ips,
            &ip,
            self.config.per_ip_requests_per_min,
            self.config.max_pending_nonces,
            now,
        )
    }

    fn check_preauth_ip_rate(&self, ip: IpAddr) -> Result<(), PublicWebViewerError> {
        let now = self.now();
        let mut rates = self.rates.lock().map_err(backend_step("rate limiter"))?;
        rates.roll(now / 60);
        charge_minute(
            &mut rates.preauth_ips,
            &ip,
            self.config.per_ip_requests_per_min,
            self.config.max_pending_nonces,
            now,
        )
    }

    fn check_close_ip_rate(&self, ip: IpAddr) -> Result<(), PublicWebViewerError> {
        let now = self.now();
        let mut rates = self.rates.lock().map_err(backend_step("rate limiter"))?;
        rates.roll(now / 60);
        charge_minute(
            &mut rates.close_ips,
            &ip,
            self.config.per_ip_requests_per_min,
            self.config.max_pending_nonces,
            now,
        )
    }

    fn check_close_wallet_rate(&self, wallet: &str) -> Result<(), PublicWebViewerError> {
        let now = self.now();
        let mut rates = self.rates.lock().map_err(backend_step("rate limiter"))?;
        rates.roll(now / 60);
        charge_minute(
            &mut rates.close_wallets,
            &wallet.to_string(),
            self.config.per_wallet_requests_per_min,
            self.config.max_pending_nonces,
            now,
        )
    }

    fn check_wallet_rate(&self, wallet: &str) -> Result<(), PublicWebViewerError> {
        let now = self.now();
        let mut rates = self.rates.lock().map_err(backend_step("rate limiter"))?;
        rates.roll(now / 60);
        charge_minute(
            &mut rates.wallets,
            &wallet.to_string(),
            self.config.per_wallet_requests_per_min,
            self.config.max_pending_nonces,
            now,
        )
    }

    fn acquire_stream(
        self: &Arc<Self>,
        ip: IpAddr,
        wallet: &str,
    ) -> Result<StreamGuard, PublicWebViewerError> {
        let mut active = self
            .concurrent
            .lock()
            .map_err(backend_step("stream limiter"))?;
        let ip_count = active.ips.get(&ip).copied().unwrap_or(0);
        let wallet_count = active.wallets.get(wallet).copied().unwrap_or(0);
        if active.global >= self.config.global_max_concurrent_streams
            || ip_count >= self.config.per_ip_max_concurrent_streams
            || wallet_count >= self.config.per_wallet_max_concurrent_streams
        {
            return Err(PublicWebViewerError::Capacity);
        }
        active.global += 1;
        active.ips.insert(ip, ip_count + 1);
        active.wallets.insert(wallet.to_string(), wallet_count + 1);
        Ok(StreamGuard {
            state: Arc::clone(self),
            ip,
            wallet: wallet.to_string(),
        })
    }

    fn reserve_staging(self: &Arc<Self>, bytes: u64) -> Result<StagingGuard, PublicWebViewerError> {
        let limit = self.config.max_temp_staging_bytes;
        let mut current = self.staged_bytes.load(Ordering::Acquire);
        loop {
            let next = current
                .checked_add(bytes)
                .filter(|next| *next <= limit)
                .ok_or(PublicWebViewerError::Capacity)?;
            match self.staged_bytes.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Ok(StagingGuard {
                        state: Arc::clone(self),
                        bytes,
                    });
                }
                Err(observed) => current = observed,
            }
        }
    }

    fn issue_nonce(
        &self,
        ip: IpAddr,
        wallet: String,
        mint_id: Option<String>,
        origin: String,
    ) -> Result<ChallengeResponse, PublicWebViewerError> {
        let issued_at = self.now();
        let expires_at = issued_at
            .checked_add(self.config.nonce_ttl_secs)
            .ok_or_else(|| backend_failure("sign-in nonce expiry", &"overflow"))?;
        let mut random = [0u8; 32];
        OsRng.fill_bytes(&mut random);
        let nonce = hex::encode(random);
        let message = siwe_message(
            &self.config,
            &wallet,
            mint_id.as_deref(),
            &origin,
            &nonce,
            issued_at,
            expires_at,
        );
        let mut nonces = self
            .nonces
            .lock()
            .map_err(backend_step("sign-in nonce store"))?;
        while let Some(oldest) = nonces.order.front() {
            let expired = nonces
                .entries
                .get(oldest)
                .is_none_or(|pending| pending.expires_at <= issued_at);
            if !expired {
                break;
            }
            let oldest = nonces.order.pop_front().expect("front exists");
            nonces.remove(&oldest);
        }
        // Live challenges are never evicted: a full store or a caller at its
        // own cap is refused instead, so one caller cannot push out others.
        let per_ip_cap = self
            .config
            .per_ip_max_pending_nonces
            .min(self.config.max_pending_nonces);
        if nonces.per_ip.get(&ip).copied().unwrap_or(0) >= per_ip_cap {
            return Err(PublicWebViewerError::TooManyRequests(1));
        }
        if nonces.entries.len() >= self.config.max_pending_nonces {
            return Err(PublicWebViewerError::Capacity);
        }
        nonces.order.push_back(nonce.clone());
        *nonces.per_ip.entry(ip).or_insert(0) += 1;
        nonces.entries.insert(
            nonce.clone(),
            PendingNonce {
                ip,
                wallet,
                mint_id,
                origin,
                message: message.clone(),
                issued_at,
                expires_at,
            },
        );
        Ok(ChallengeResponse {
            message,
            nonce,
            expires_at,
            server_time: issued_at,
        })
    }

    fn consume_nonce(&self, nonce: &str) -> Result<PendingNonce, PublicWebViewerError> {
        let mut nonces = self
            .nonces
            .lock()
            .map_err(backend_step("sign-in nonce store"))?;
        let pending = nonces
            .remove(nonce)
            .ok_or(PublicWebViewerError::Unauthorized)?;
        nonces.order.retain(|candidate| candidate != nonce);
        Ok(pending)
    }

    fn issue_token(
        &self,
        wallet: &str,
        mint_id: Option<&str>,
    ) -> Result<String, PublicWebViewerError> {
        let issued_at = self.now();
        let claims = SessionClaims {
            schema: "elastos.public-web-viewer.session.v1".to_string(),
            wallet: wallet.to_string(),
            mint_id: mint_id.map(str::to_string),
            viewer_handle: None,
            issued_at,
            expires_at: issued_at + self.config.login_session_ttl_secs,
            key_epoch: self.key_epoch,
        };
        self.sign_token_claims(&claims)
    }

    fn issue_custody_token(
        &self,
        opened: &CustodyOpenResult,
    ) -> Result<String, PublicWebViewerError> {
        let issued_at = self.now();
        if opened.expires_at <= issued_at
            || opened.expires_at.saturating_sub(issued_at) > self.config.session_ttl_secs
            || normalize_wallet(&opened.wallet).as_deref() != Ok(opened.wallet.as_str())
            || validate_custody_mint_id(&opened.mint_id).is_err()
            || !valid_custody_handle(&opened.viewer_handle)
        {
            return Err(backend_failure(
                "custody token",
                &"the opened session is malformed",
            ));
        }
        let claims = SessionClaims {
            schema: "elastos.public-web-viewer.custody-session.v1".to_string(),
            wallet: opened.wallet.clone(),
            mint_id: Some(opened.mint_id.clone()),
            viewer_handle: Some(opened.viewer_handle.clone()),
            issued_at,
            expires_at: opened.expires_at,
            key_epoch: self.key_epoch,
        };
        self.sign_token_claims(&claims)
    }

    fn sign_token_claims(&self, claims: &SessionClaims) -> Result<String, PublicWebViewerError> {
        let payload = serde_json::to_vec(&claims).map_err(backend_step("session token"))?;
        let mut mac = <HmacSha256 as Mac>::new_from_slice(self.key.0.as_ref())
            .map_err(backend_step("session token"))?;
        mac.update(&payload);
        let tag = mac.finalize().into_bytes();
        Ok(format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(payload),
            URL_SAFE_NO_PAD.encode(tag)
        ))
    }

    fn verify_token(&self, token: &str) -> Result<SessionClaims, PublicWebViewerError> {
        if token.len() > MAX_TOKEN_BYTES {
            return Err(PublicWebViewerError::Unauthorized);
        }
        let (payload, tag) = token
            .split_once('.')
            .ok_or(PublicWebViewerError::Unauthorized)?;
        if tag.contains('.') {
            return Err(PublicWebViewerError::Unauthorized);
        }
        let payload = URL_SAFE_NO_PAD
            .decode(payload)
            .map_err(|_| PublicWebViewerError::Unauthorized)?;
        let tag = URL_SAFE_NO_PAD
            .decode(tag)
            .map_err(|_| PublicWebViewerError::Unauthorized)?;
        let mut mac = <HmacSha256 as Mac>::new_from_slice(self.key.0.as_ref())
            .map_err(backend_step("session token"))?;
        mac.update(&payload);
        mac.verify_slice(&tag)
            .map_err(|_| PublicWebViewerError::Unauthorized)?;
        let claims: SessionClaims =
            serde_json::from_slice(&payload).map_err(|_| PublicWebViewerError::Unauthorized)?;
        let now = self.now();
        let legacy = claims.schema == "elastos.public-web-viewer.session.v1"
            && claims.viewer_handle.is_none();
        let custody = claims.schema == "elastos.public-web-viewer.custody-session.v1"
            && claims.mint_id.is_some()
            && claims
                .viewer_handle
                .as_deref()
                .is_some_and(valid_custody_handle);
        if (!legacy && !custody)
            || claims.key_epoch != self.key_epoch
            || claims.issued_at > now.saturating_add(30)
            || claims.expires_at <= now
            || claims.expires_at.saturating_sub(claims.issued_at)
                > if legacy {
                    self.config.login_session_ttl_secs
                } else {
                    self.config.session_ttl_secs
                }
            || normalize_wallet(&claims.wallet).as_deref() != Ok(claims.wallet.as_str())
            || claims
                .mint_id
                .as_deref()
                .is_some_and(|mint| validate_mint_id(mint).is_err())
        {
            return Err(PublicWebViewerError::Unauthorized);
        }
        Ok(claims)
    }
}

impl ViewerState {
    /// The viewer session (`session.v1`) presented as the bearer. Custody
    /// tokens are not sessions and are refused.
    fn session_claims(&self, headers: &HeaderMap) -> Result<SessionClaims, PublicWebViewerError> {
        let claims = self.verify_token(bearer_token(headers)?)?;
        if claims.schema != "elastos.public-web-viewer.session.v1" || claims.viewer_handle.is_some()
        {
            return Err(PublicWebViewerError::Unauthorized);
        }
        Ok(claims)
    }
}

impl SessionClaims {
    fn custody_scope(&self) -> CustodySessionScope<'_> {
        CustodySessionScope {
            wallet: &self.wallet,
            mint_id: self.mint_id.as_deref(),
        }
    }
}

struct StreamGuard {
    state: Arc<ViewerState>,
    ip: IpAddr,
    wallet: String,
}

impl Drop for StreamGuard {
    fn drop(&mut self) {
        let Ok(mut active) = self.state.concurrent.lock() else {
            return;
        };
        active.global = active.global.saturating_sub(1);
        decrement_count(&mut active.ips, &self.ip);
        decrement_count(&mut active.wallets, &self.wallet);
    }
}

fn decrement_count<Key: Eq + std::hash::Hash + Clone>(counts: &mut HashMap<Key, usize>, key: &Key) {
    if let Some(count) = counts.get_mut(key) {
        *count = count.saturating_sub(1);
        if *count == 0 {
            counts.remove(key);
        }
    }
}

struct StagingGuard {
    state: Arc<ViewerState>,
    bytes: u64,
}

impl StagingGuard {
    fn shrink_to(&mut self, actual_bytes: u64) -> Result<(), PublicWebViewerError> {
        let released = self
            .bytes
            .checked_sub(actual_bytes)
            .ok_or_else(|| backend_failure("byte budget", &"underflow"))?;
        self.state
            .staged_bytes
            .fetch_sub(released, Ordering::AcqRel);
        self.bytes = actual_bytes;
        Ok(())
    }
}

impl Drop for StagingGuard {
    fn drop(&mut self) {
        self.state
            .staged_bytes
            .fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

struct GuardedChunkStream {
    chunk: Option<Bytes>,
    _stream: StreamGuard,
    _staging: StagingGuard,
}

impl Stream for GuardedChunkStream {
    type Item = Result<Bytes, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Poll::Ready(self.chunk.take().map(Ok))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChallengeRequest {
    wallet: String,
    #[serde(default)]
    mint_id: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct ChallengeResponse {
    message: String,
    nonce: String,
    expires_at: u64,
    server_time: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyRequest {
    message: String,
    signature: String,
    #[serde(default)]
    mint_id: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct VerifyResponse {
    token: String,
    expires_at: u64,
    server_time: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CustodyPrepareRequest {
    wallet: String,
    #[serde(default)]
    mint_id: Option<String>,
    #[serde(default)]
    ledger: Option<String>,
    #[serde(default)]
    token_id: Option<String>,
    #[serde(default)]
    metadata_uri: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct CustodyPrepareResponse {
    prepare_id: String,
    signing_message: String,
    expires_at: u64,
    mint_id: String,
    server_time: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CustodyOpenRequest {
    prepare_id: String,
    signature: String,
}

#[derive(Serialize, Deserialize)]
struct CustodyOpenResponse {
    token: String,
    expires_at: u64,
    server_time: u64,
    mint_id: String,
    content_kind: String,
    part_count: u32,
    mime_type: String,
    codecs: Option<String>,
    total_bytes: Option<u64>,
    renditions: Vec<ViewerRendition>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct MediaQuery {
    part: Option<String>,
    rendition: Option<u8>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionClaims {
    schema: String,
    wallet: String,
    mint_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    viewer_handle: Option<String>,
    issued_at: u64,
    expires_at: u64,
    key_epoch: u64,
}

pub(crate) fn router(
    config: PublicWebViewerConfig,
    backend: Arc<dyn PublicWebViewerBackend>,
) -> Result<Router, PublicWebViewerError> {
    router_with_clock(config, backend, Arc::new(system_now))
}

fn router_with_clock(
    config: PublicWebViewerConfig,
    backend: Arc<dyn PublicWebViewerBackend>,
    now: Arc<Clock>,
) -> Result<Router, PublicWebViewerError> {
    let state = ViewerState::new(config, backend, now)?;
    Ok(router_from_state(state))
}

fn router_from_state(state: Arc<ViewerState>) -> Router {
    Router::new()
        .route("/health", get(health).options(preflight_get))
        .route("/siwe/challenge", post(challenge).options(preflight_post))
        .route("/siwe/verify", post(verify).options(preflight_post))
        .route(
            "/custody/prepare",
            post(custody_prepare).options(preflight_post),
        )
        .route("/custody/open", post(custody_open).options(preflight_post))
        .route(
            "/custody/close",
            post(custody_close).options(preflight_post),
        )
        .route("/media/:mint_id", get(media).options(preflight_get))
        .route(
            "/object/:mint_id/:chunk_index",
            get(object_chunk).options(preflight_get),
        )
        .fallback(not_found)
        .layer(DefaultBodyLimit::max(8 * 1024))
        .with_state(Arc::clone(&state))
        .layer(middleware::from_fn_with_state(state, security_middleware))
}

fn system_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

async fn security_middleware(
    State(state): State<Arc<ViewerState>>,
    request: Request<Body>,
    next: Next,
) -> Response {
    if !state.config.enabled {
        return attach_security(StatusCode::NOT_FOUND.into_response(), None);
    }
    let origin = match request.headers().get(ORIGIN) {
        Some(value) => match value.to_str() {
            Ok(origin)
                if state
                    .config
                    .allowed_web_origins
                    .iter()
                    .any(|item| item == origin) =>
            {
                Some(origin.to_string())
            }
            _ => return attach_security(PublicWebViewerError::Forbidden.response(), None),
        },
        None if matches!(request.uri().path(), "/health" | "/public/viewer/health") => None,
        None => return attach_security(PublicWebViewerError::Forbidden.response(), None),
    };
    let response = next.run(request).await;
    attach_security(response, origin.as_deref())
}

fn attach_security(mut response: Response, origin: Option<&str>) -> Response {
    let headers = response.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    if let Some(origin) = origin.and_then(|value| HeaderValue::from_str(value).ok()) {
        headers.insert("access-control-allow-origin", origin);
        headers.insert(VARY, HeaderValue::from_static("Origin"));
        headers.insert(
            "access-control-allow-methods",
            HeaderValue::from_static("GET, POST, OPTIONS"),
        );
        headers.insert(
            "access-control-allow-headers",
            HeaderValue::from_static("Authorization, Content-Type"),
        );
        headers.insert(
            "access-control-expose-headers",
            HeaderValue::from_static("Retry-After"),
        );
    }
    response
}

async fn preflight_get(headers: HeaderMap) -> Response {
    preflight(headers, "GET")
}

async fn preflight_post(headers: HeaderMap) -> Response {
    preflight(headers, "POST")
}

fn preflight(headers: HeaderMap, allowed_method: &str) -> Response {
    let Ok(method) = headers
        .get("access-control-request-method")
        .ok_or(())
        .and_then(|method| method.to_str().map_err(|_| ()))
    else {
        return PublicWebViewerError::Forbidden.response();
    };
    if method != allowed_method {
        return PublicWebViewerError::Forbidden.response();
    }
    if let Some(requested) = headers.get("access-control-request-headers") {
        let Ok(requested) = requested.to_str() else {
            return PublicWebViewerError::Forbidden.response();
        };
        if requested.split(',').any(|header| {
            !matches!(
                header.trim().to_ascii_lowercase().as_str(),
                "authorization" | "content-type"
            )
        }) {
            return PublicWebViewerError::Forbidden.response();
        }
    }
    StatusCode::NO_CONTENT.into_response()
}

async fn health(
    State(state): State<Arc<ViewerState>>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
) -> Response {
    let rate_result =
        client_ip(&state.config, peer, &headers).and_then(|ip| state.check_ip_rate(ip));
    if let Err(error) = rate_result {
        return error.response();
    }
    let (active, active_ips, active_wallets) = state
        .concurrent
        .lock()
        .map(|counts| (counts.global, counts.ips.len(), counts.wallets.len()))
        .unwrap_or_default();
    Json(json!({
        "enabled": true,
        "server_time": state.now(),
        "capacity": {
            "active_streams": active,
            "active_ip_buckets": active_ips,
            "active_wallet_buckets": active_wallets,
            "global_stream_limit": state.config.global_max_concurrent_streams,
            "staged_bytes": state.staged_bytes.load(Ordering::Acquire),
            "staging_limit_bytes": state.config.max_temp_staging_bytes,
        }
    }))
    .into_response()
}

async fn challenge(
    State(state): State<Arc<ViewerState>>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    Json(input): Json<ChallengeRequest>,
) -> Response {
    let result = (|| {
        let origin = required_origin(&state.config, &headers)?;
        let ip = client_ip(&state.config, peer, &headers)?;
        let wallet = normalize_wallet(&input.wallet)?;
        if let Some(mint_id) = input.mint_id.as_deref() {
            validate_mint_id(mint_id)?;
        }
        state.check_preauth_ip_rate(ip)?;
        state.issue_nonce(ip, wallet, input.mint_id, origin)
    })();
    match result {
        Ok(response) => Json(response).into_response(),
        Err(error) => error.response(),
    }
}

async fn verify(
    State(state): State<Arc<ViewerState>>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    Json(input): Json<VerifyRequest>,
) -> Response {
    let result = verify_inner(&state, peer, &headers, input).await;
    match result {
        Ok(response) => Json(response).into_response(),
        Err(error) => error.response(),
    }
}

async fn verify_inner(
    state: &Arc<ViewerState>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: &HeaderMap,
    input: VerifyRequest,
) -> Result<VerifyResponse, PublicWebViewerError> {
    let origin = required_origin(&state.config, headers)?;
    let ip = client_ip(&state.config, peer, headers)?;
    let parsed = parse_siwe(&input.message)?;
    state.check_preauth_ip_rate(ip)?;
    let pending = state.consume_nonce(parsed.nonce)?;
    if parsed.domain != state.config.siwe_domain
        || parsed.chain_id != state.config.expected_chain_id
        || parsed.uri != origin
        || parsed.uri != pending.origin
        || parsed.wallet != pending.wallet
        || parsed.mint_id != pending.mint_id.as_deref()
        || input.mint_id.as_deref() != pending.mint_id.as_deref()
        || parsed.issued_at != pending.issued_at
        || parsed.expires_at != pending.expires_at
        || input.message != pending.message
        || state.now() >= pending.expires_at
    {
        return Err(PublicWebViewerError::Unauthorized);
    }
    if recover_wallet_strict(&input.message, &input.signature)? != pending.wallet {
        return Err(PublicWebViewerError::Unauthorized);
    }
    // The wallet's budget is charged only once the wallet has proven itself.
    state.check_wallet_rate(&pending.wallet)?;
    if let Some(mint_id) = pending.mint_id.as_deref() {
        if !state
            .backend
            .verify_erc_ownership(&pending.wallet, mint_id)
            .await?
        {
            return Err(PublicWebViewerError::Forbidden);
        }
    }
    let token = state.issue_token(&pending.wallet, pending.mint_id.as_deref())?;
    let now = state.now();
    Ok(VerifyResponse {
        token,
        expires_at: now + state.config.login_session_ttl_secs,
        server_time: now,
    })
}

async fn custody_prepare(
    State(state): State<Arc<ViewerState>>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    Json(input): Json<CustodyPrepareRequest>,
) -> Response {
    let result = async {
        required_origin(&state.config, &headers)?;
        let ip = client_ip(&state.config, peer, &headers)?;
        let wallet = normalize_wallet(&input.wallet)?;
        let item = ViewerItemRef::from_request(
            input.mint_id,
            input.ledger,
            input.token_id,
            input.metadata_uri,
        )?;
        if let ViewerItemRef::Mint(mint_id) = &item {
            validate_custody_mint_id(mint_id)?;
        }
        state.check_ip_rate(ip)?;
        let session = state.session_claims(&headers)?;
        if session.wallet != wallet {
            return Err(PublicWebViewerError::Forbidden);
        }
        let mint_id = match item {
            ViewerItemRef::Mint(mint_id) => mint_id,
            ViewerItemRef::Chain(asset) => {
                let chain = state.config.expected_chain_id;
                let mint_id = state
                    .backend
                    .resolve_custody_mint(session.custody_scope(), &asset, chain, state.now())
                    .await?;
                validate_custody_mint_id(&mint_id).map_err(backend_step("resolved mint id"))?;
                mint_id
            }
        };
        if !session.custody_scope().covers(&wallet, &mint_id) {
            tracing::debug!("public viewer: custody prepare refused for the presented session");
            return Err(PublicWebViewerError::Forbidden);
        }
        state.check_wallet_rate(&wallet)?;
        let _capacity = state.acquire_stream(ip, &wallet)?;
        let now = state.now();
        let prepared = state
            .backend
            .prepare_custody_viewer(
                &wallet,
                &mint_id,
                now,
                state.config.session_ttl_secs,
                state.config.expected_chain_id,
                PendingLimits {
                    total: state.config.max_pending_nonces,
                    per_wallet: state.config.per_wallet_max_concurrent_streams,
                },
            )
            .await?;
        Ok::<_, PublicWebViewerError>(CustodyPrepareResponse {
            prepare_id: prepared.prepare_id,
            signing_message: prepared.signing_message,
            expires_at: prepared.expires_at,
            mint_id,
            server_time: now,
        })
    }
    .await;
    match result {
        Ok(response) => Json(response).into_response(),
        Err(error) => error.response(),
    }
}

async fn custody_open(
    State(state): State<Arc<ViewerState>>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    Json(input): Json<CustodyOpenRequest>,
) -> Response {
    let result = async {
        required_origin(&state.config, &headers)?;
        let ip = client_ip(&state.config, peer, &headers)?;
        state.check_ip_rate(ip)?;
        if input.prepare_id.len() != 64
            || !input
                .prepare_id
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(PublicWebViewerError::Unauthorized);
        }
        let session = state.session_claims(&headers)?;
        state.check_wallet_rate(&session.wallet)?;
        let _capacity = state.acquire_stream(ip, &session.wallet)?;
        let opened = state
            .backend
            .open_custody_viewer(
                &input.prepare_id,
                &input.signature,
                session.custody_scope(),
                state.now(),
            )
            .await?;
        let token = match state.issue_custody_token(&opened) {
            Ok(token) => token,
            Err(error) => {
                let _ = state
                    .backend
                    .close_custody_viewer(&opened.wallet, &opened.mint_id, &opened.viewer_handle)
                    .await;
                return Err(error);
            }
        };
        let content = opened.content;
        Ok::<_, PublicWebViewerError>(CustodyOpenResponse {
            token,
            expires_at: opened.expires_at,
            server_time: state.now(),
            mint_id: opened.mint_id,
            content_kind: opened.content_kind,
            part_count: opened.part_count,
            mime_type: content.mime_type,
            codecs: content.codecs,
            total_bytes: content.total_bytes,
            renditions: content.renditions,
        })
    }
    .await;
    match result {
        Ok(response) => Json(response).into_response(),
        Err(error) => error.response(),
    }
}

async fn custody_close(
    State(state): State<Arc<ViewerState>>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
) -> Response {
    let result = async {
        required_origin(&state.config, &headers)?;
        // Close has its own bounded allowance and takes no stream slot: a
        // saturated playback budget must never keep a session open.
        let ip = client_ip(&state.config, peer, &headers)?;
        state.check_close_ip_rate(ip)?;
        let claims = state.verify_token(bearer_token(&headers)?)?;
        state.check_close_wallet_rate(&claims.wallet)?;
        let mint_id = claims
            .mint_id
            .as_deref()
            .ok_or(PublicWebViewerError::Unauthorized)?;
        let viewer_handle = claims
            .viewer_handle
            .as_deref()
            .ok_or(PublicWebViewerError::Unauthorized)?;
        state
            .backend
            .close_custody_viewer(&claims.wallet, mint_id, viewer_handle)
            .await?;
        Ok::<_, PublicWebViewerError>(())
    }
    .await;
    match result {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => error.response(),
    }
}

async fn media(
    State(state): State<Arc<ViewerState>>,
    Path(mint_id): Path<String>,
    Query(query): Query<MediaQuery>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
) -> Response {
    let range = match parse_range(headers.get(RANGE)) {
        Ok(range) => range,
        Err(error) => return error.response(),
    };
    let reservation = reservation_for_range(range.as_ref(), state.config.max_temp_staging_bytes);
    let request = MediaRequest::Media {
        range: range.clone(),
        max_bytes: reservation,
    };
    let custody_part = match custody_media_part(&query) {
        Ok(part) => part,
        Err(error) => return error.response(),
    };
    stream_part(
        state,
        mint_id,
        peer,
        headers,
        request,
        custody_part,
        range.is_some(),
    )
    .await
}

async fn object_chunk(
    State(state): State<Arc<ViewerState>>,
    Path((mint_id, chunk_index)): Path<(String, u64)>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
) -> Response {
    let max_bytes = state
        .config
        .max_temp_staging_bytes
        .min(MAX_SINGLE_READ_RESERVATION_BYTES);
    stream_part(
        state,
        mint_id,
        peer,
        headers,
        MediaRequest::ObjectChunk {
            chunk_index,
            max_bytes,
        },
        u32::try_from(chunk_index)
            .ok()
            .map(|chunk_index| CustodyPartRequest::ObjectChunk { chunk_index }),
        false,
    )
    .await
}

async fn stream_part(
    state: Arc<ViewerState>,
    mint_id: String,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    request: MediaRequest,
    custody_part: Option<CustodyPartRequest>,
    partial: bool,
) -> Response {
    let result = stream_part_inner(
        &state,
        &mint_id,
        peer,
        &headers,
        request,
        custody_part,
        partial,
    )
    .await;
    match result {
        Ok(response) => response,
        Err(error) => error.response(),
    }
}

async fn stream_part_inner(
    state: &Arc<ViewerState>,
    mint_id: &str,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: &HeaderMap,
    request: MediaRequest,
    custody_part: Option<CustodyPartRequest>,
    partial: bool,
) -> Result<Response, PublicWebViewerError> {
    validate_mint_id(mint_id)?;
    let ip = client_ip(&state.config, peer, headers)?;
    let claims = match bearer_token(headers).and_then(|token| state.verify_token(token)) {
        Ok(claims) => claims,
        Err(error) => {
            // A request without a valid session still spends the IP budget.
            state.check_ip_rate(ip)?;
            return Err(error);
        }
    };
    // A custody read is bounded by its session (one signature per open, its
    // lifetime, the stream caps below and the pool's byte budget), not by
    // the minute counters: playback alone reads about once a second.
    if claims.viewer_handle.is_none() {
        state.check_ip_rate(ip)?;
        state.check_wallet_rate(&claims.wallet)?;
    }
    let charge_custody_refusal = |error: PublicWebViewerError| match state.check_ip_rate(ip) {
        Err(rate) => rate,
        Ok(()) => error,
    };
    if claims
        .mint_id
        .as_deref()
        .is_some_and(|bound| bound != mint_id)
    {
        return Err(if claims.viewer_handle.is_some() {
            charge_custody_refusal(PublicWebViewerError::Forbidden)
        } else {
            PublicWebViewerError::Forbidden
        });
    }
    let stream_guard = state.acquire_stream(ip, &claims.wallet)?;
    let custody_handle = claims.viewer_handle.as_deref();
    if custody_handle.is_some() {
        validate_custody_mint_id(mint_id).map_err(charge_custody_refusal)?;
        if claims.mint_id.as_deref() != Some(mint_id) {
            return Err(charge_custody_refusal(PublicWebViewerError::Forbidden));
        }
    } else if claims.mint_id.is_none()
        && !state
            .backend
            .verify_erc_ownership(&claims.wallet, mint_id)
            .await?
    {
        return Err(PublicWebViewerError::Forbidden);
    }
    let accept_ranges = matches!(&request, MediaRequest::Media { .. });
    let reservation = if custody_handle.is_some() {
        state
            .config
            .max_temp_staging_bytes
            .min(MAX_SINGLE_READ_RESERVATION_BYTES)
    } else {
        request.max_bytes()
    };
    let mut staging_guard = state.reserve_staging(reservation)?;
    let mut chunk = match custody_handle {
        Some(viewer_handle) => {
            let part = custody_part.ok_or_else(|| {
                charge_custody_refusal(PublicWebViewerError::BadRequest(
                    "custody media part is required",
                ))
            })?;
            let chunk = match state
                .backend
                .read_custody_viewer(
                    &claims.wallet,
                    mint_id,
                    viewer_handle,
                    part,
                    reservation,
                    state.now(),
                )
                .await
            {
                Ok(chunk) => chunk,
                Err(
                    error @ (PublicWebViewerError::Unauthorized
                    | PublicWebViewerError::Forbidden
                    | PublicWebViewerError::AccessEnded),
                ) => return Err(charge_custody_refusal(error)),
                Err(error) => return Err(error),
            };
            if let MediaRequest::Media { range, .. } = &request {
                slice_staged_chunk(chunk, range.as_ref())?
            } else {
                chunk
            }
        }
        None => {
            state
                .backend
                .fetch_media_part(&claims.wallet, mint_id, request)
                .await?
        }
    };
    if chunk.bytes.is_empty() {
        return Err(backend_failure("media response", &"empty part"));
    }
    let len = chunk.bytes.len() as u64;
    staging_guard.shrink_to(len)?;
    let mut response = Response::new(Body::from_stream(GuardedChunkStream {
        chunk: Some(chunk.bytes),
        _stream: stream_guard,
        _staging: staging_guard,
    }));
    *response.status_mut() = if partial {
        StatusCode::PARTIAL_CONTENT
    } else {
        StatusCode::OK
    };
    let content_type = HeaderValue::from_str(&chunk.content_type)
        .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream"));
    response.headers_mut().insert(CONTENT_TYPE, content_type);
    if accept_ranges {
        response
            .headers_mut()
            .insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    }
    response.headers_mut().insert(
        CONTENT_LENGTH,
        HeaderValue::from_str(&len.to_string()).map_err(backend_step("media response"))?,
    );
    if partial {
        let start = chunk
            .range_start
            .take()
            .ok_or_else(|| backend_failure("media response", &"range header"))?;
        let total = chunk
            .total_len
            .ok_or_else(|| backend_failure("media response", &"range header"))?;
        let end = start
            .checked_add(len - 1)
            .filter(|end| *end < total)
            .ok_or_else(|| backend_failure("media response", &"range header"))?;
        response.headers_mut().insert(
            CONTENT_RANGE,
            HeaderValue::from_str(&format!("bytes {start}-{end}/{total}"))
                .map_err(backend_step("media response"))?,
        );
    }
    Ok(response)
}

async fn not_found() -> Response {
    PublicWebViewerError::NotFound.response()
}

fn required_origin(
    config: &PublicWebViewerConfig,
    headers: &HeaderMap,
) -> Result<String, PublicWebViewerError> {
    let origin = headers
        .get(ORIGIN)
        .and_then(|value| value.to_str().ok())
        .ok_or(PublicWebViewerError::Forbidden)?;
    if config.allowed_web_origins.iter().any(|item| item == origin) {
        Ok(origin.to_string())
    } else {
        Err(PublicWebViewerError::Forbidden)
    }
}

fn client_ip(
    config: &PublicWebViewerConfig,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: &HeaderMap,
) -> Result<IpAddr, PublicWebViewerError> {
    if config.trust_forwarded_for {
        if let Some(value) = headers.get("x-forwarded-for") {
            let value = value
                .to_str()
                .map_err(|_| PublicWebViewerError::BadRequest("invalid forwarded address"))?;
            if value.len() > 512 {
                return Err(PublicWebViewerError::BadRequest(
                    "invalid forwarded address",
                ));
            }
            return value
                .split(',')
                .next_back()
                .map(str::trim)
                .ok_or(PublicWebViewerError::BadRequest(
                    "invalid forwarded address",
                ))?
                .parse()
                .map_err(|_| PublicWebViewerError::BadRequest("invalid forwarded address"));
        }
    }
    match peer {
        Some(ConnectInfo(address)) => Ok(address.ip()),
        None if cfg!(test) => Ok(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
        None => Err(PublicWebViewerError::BadRequest(
            "client address unavailable",
        )),
    }
}

fn bearer_token(headers: &HeaderMap) -> Result<&str, PublicWebViewerError> {
    let value = headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .ok_or(PublicWebViewerError::Unauthorized)?;
    let token = value
        .split_once(' ')
        .and_then(|(scheme, token)| scheme.eq_ignore_ascii_case("bearer").then_some(token))
        .ok_or(PublicWebViewerError::Unauthorized)?;
    if token.is_empty() || token.contains(char::is_whitespace) {
        return Err(PublicWebViewerError::Unauthorized);
    }
    Ok(token)
}

fn normalize_wallet(wallet: &str) -> Result<String, PublicWebViewerError> {
    elastos_runtime::auth::validate_evm_address(wallet)
        .map_err(|_| PublicWebViewerError::BadRequest("invalid wallet address"))?;
    Ok(elastos_runtime::auth::normalize_evm_address(wallet))
}

pub(super) fn recover_wallet_strict(
    message: &str,
    signature: &str,
) -> Result<String, PublicWebViewerError> {
    let encoded = signature.strip_prefix("0x").unwrap_or(signature);
    if encoded.len() != 130 {
        return Err(PublicWebViewerError::Unauthorized);
    }
    let bytes = hex::decode(encoded).map_err(|_| PublicWebViewerError::Unauthorized)?;
    let parsed = k256::ecdsa::Signature::try_from(&bytes[..64])
        .map_err(|_| PublicWebViewerError::Unauthorized)?;
    if parsed.normalize_s() != parsed || !matches!(bytes[64], 0 | 1 | 27 | 28) {
        return Err(PublicWebViewerError::Unauthorized);
    }
    let (wallet, _) = elastos_runtime::auth::recover_evm_address(message, signature)
        .map_err(|_| PublicWebViewerError::Unauthorized)?;
    normalize_wallet(&wallet).map_err(|_| PublicWebViewerError::Unauthorized)
}

fn validate_mint_id(mint_id: &str) -> Result<(), PublicWebViewerError> {
    if mint_id.is_empty()
        || mint_id.len() > MAX_MINT_ID_BYTES
        || !mint_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b':' | b'.'))
    {
        return Err(PublicWebViewerError::BadRequest("invalid mint id"));
    }
    Ok(())
}

fn validate_custody_mint_id(mint_id: &str) -> Result<(), PublicWebViewerError> {
    if mint_id.len() != 64 || !mint_id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(PublicWebViewerError::BadRequest(
            "custody mint id must be 32-byte hex",
        ));
    }
    Ok(())
}

fn valid_custody_handle(handle: &str) -> bool {
    handle.len() == 64 && handle.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn custody_media_part(
    query: &MediaQuery,
) -> Result<Option<CustodyPartRequest>, PublicWebViewerError> {
    let Some(part) = query.part.as_deref() else {
        if query.rendition.is_some() {
            return Err(PublicWebViewerError::BadRequest(
                "rendition requires a media part",
            ));
        }
        return Ok(None);
    };
    if part == "init" {
        return Ok(Some(CustodyPartRequest::MediaInit {
            rendition: query.rendition,
        }));
    }
    let index = part
        .parse::<u32>()
        .map_err(|_| PublicWebViewerError::BadRequest("invalid custody media part"))?;
    Ok(Some(CustodyPartRequest::MediaSegment {
        index,
        rendition: query.rendition,
    }))
}

fn slice_staged_chunk(
    mut chunk: StagedChunk,
    range: Option<&ByteRange>,
) -> Result<StagedChunk, PublicWebViewerError> {
    let total = u64::try_from(chunk.bytes.len()).map_err(backend_step("media response"))?;
    let Some(range) = range else {
        chunk.total_len = Some(total);
        chunk.range_start = None;
        return Ok(chunk);
    };
    if total == 0 {
        return Err(PublicWebViewerError::NotFound);
    }
    let (start, end) = match range {
        ByteRange::FromTo {
            start,
            end_inclusive,
        } if *start < total => (*start, (*end_inclusive).min(total - 1)),
        ByteRange::From { start } if *start < total => (*start, total - 1),
        ByteRange::Suffix { length } => (total.saturating_sub((*length).min(total)), total - 1),
        _ => return Err(PublicWebViewerError::RangeNotSatisfiable(total)),
    };
    chunk.bytes = Bytes::copy_from_slice(&chunk.bytes[start as usize..=end as usize]);
    chunk.total_len = Some(total);
    chunk.range_start = Some(start);
    Ok(chunk)
}

fn parse_range(value: Option<&HeaderValue>) -> Result<Option<ByteRange>, PublicWebViewerError> {
    let Some(value) = value else {
        return Ok(None);
    };
    let value = value
        .to_str()
        .map_err(|_| PublicWebViewerError::BadRequest("invalid Range header"))?;
    if value.len() > 128 || value.contains(',') {
        return Err(PublicWebViewerError::BadRequest("invalid Range header"));
    }
    let range = value
        .strip_prefix("bytes=")
        .ok_or(PublicWebViewerError::BadRequest("invalid Range header"))?;
    let (start, end) = range
        .split_once('-')
        .ok_or(PublicWebViewerError::BadRequest("invalid Range header"))?;
    match (start.is_empty(), end.is_empty()) {
        (true, true) => Err(PublicWebViewerError::BadRequest("invalid Range header")),
        (true, false) => {
            let length = end
                .parse::<u64>()
                .ok()
                .filter(|length| *length > 0)
                .ok_or(PublicWebViewerError::BadRequest("invalid Range header"))?;
            Ok(Some(ByteRange::Suffix { length }))
        }
        (false, true) => Ok(Some(ByteRange::From {
            start: start
                .parse()
                .map_err(|_| PublicWebViewerError::BadRequest("invalid Range header"))?,
        })),
        (false, false) => {
            let start = start
                .parse::<u64>()
                .map_err(|_| PublicWebViewerError::BadRequest("invalid Range header"))?;
            let end_inclusive = end
                .parse::<u64>()
                .map_err(|_| PublicWebViewerError::BadRequest("invalid Range header"))?;
            if start > end_inclusive {
                return Err(PublicWebViewerError::BadRequest("invalid Range header"));
            }
            Ok(Some(ByteRange::FromTo {
                start,
                end_inclusive,
            }))
        }
    }
}

fn reservation_for_range(range: Option<&ByteRange>, maximum: u64) -> u64 {
    match range {
        Some(ByteRange::FromTo {
            start,
            end_inclusive,
        }) => end_inclusive
            .saturating_sub(*start)
            .saturating_add(1)
            .min(maximum),
        Some(ByteRange::Suffix { length }) => (*length).min(maximum),
        Some(ByteRange::From { .. }) | None => maximum.min(MAX_SINGLE_READ_RESERVATION_BYTES),
    }
}

#[cfg(test)]
pub(in crate::api) mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize};

    use axum::body::to_bytes;
    use k256::ecdsa::SigningKey;
    use sha3::{Digest as _, Keccak256};
    use tower::ServiceExt as _;

    const ORIGIN_VALUE: &str = "https://base.ela.city";
    const MINT: &str = "base:8453:0xabc:7";
    const CUSTODY_MINT: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    /// The chain asset the mock gateway holds a listing for, as `CUSTODY_MINT`.
    const CUSTODY_LEDGER: &str = "0x00000000000000000000000000000000000000aa";
    const CUSTODY_TOKEN_ID_HEX: &str = "0x2a";
    const CUSTODY_TOKEN_URI: &str = "ipfs://bafyfolder";

    struct MockCustodyPending {
        wallet: String,
        mint_id: String,
        signing_message: String,
        expires_at: u64,
    }

    pub(in crate::api) struct MockBackend {
        owner: AtomicBool,
        fail_fetch: AtomicBool,
        ownership_checks: AtomicUsize,
        fetches: AtomicUsize,
        custody_counter: AtomicUsize,
        custody_pending: Mutex<HashMap<String, MockCustodyPending>>,
        custody_sessions: Mutex<HashMap<String, (String, String)>>,
    }

    impl MockBackend {
        pub(in crate::api) fn new(owner: bool) -> Arc<Self> {
            Arc::new(Self {
                owner: AtomicBool::new(owner),
                fail_fetch: AtomicBool::new(false),
                ownership_checks: AtomicUsize::new(0),
                fetches: AtomicUsize::new(0),
                custody_counter: AtomicUsize::new(1),
                custody_pending: Mutex::new(HashMap::new()),
                custody_sessions: Mutex::new(HashMap::new()),
            })
        }
    }

    #[async_trait::async_trait]
    impl PublicWebViewerBackend for MockBackend {
        async fn verify_erc_ownership(
            &self,
            _wallet: &str,
            _mint_id: &str,
        ) -> Result<bool, PublicWebViewerError> {
            self.ownership_checks.fetch_add(1, Ordering::AcqRel);
            Ok(self.owner.load(Ordering::Acquire))
        }

        async fn fetch_media_part(
            &self,
            _wallet: &str,
            _mint_id: &str,
            request: MediaRequest,
        ) -> Result<StagedChunk, PublicWebViewerError> {
            self.fetches.fetch_add(1, Ordering::AcqRel);
            if self.fail_fetch.load(Ordering::Acquire) {
                return Err(PublicWebViewerError::Backend);
            }
            match request {
                MediaRequest::Media { range, max_bytes } => {
                    let all = Bytes::from_static(b"abcdefgh");
                    let total = all.len() as u64;
                    let (start, end, partial) = match range {
                        None => (0, total - 1, false),
                        Some(ByteRange::FromTo {
                            start,
                            end_inclusive,
                        }) if start < total => (start, end_inclusive.min(total - 1), true),
                        Some(ByteRange::From { start }) if start < total => {
                            (start, total - 1, true)
                        }
                        Some(ByteRange::Suffix { length }) => {
                            (total.saturating_sub(length.min(total)), total - 1, true)
                        }
                        _ => return Err(PublicWebViewerError::RangeNotSatisfiable(total)),
                    };
                    let bytes = all.slice(start as usize..=end as usize);
                    if bytes.len() as u64 > max_bytes {
                        return Err(PublicWebViewerError::Backend);
                    }
                    Ok(StagedChunk {
                        bytes,
                        content_type: "video/mp4".to_string(),
                        total_len: Some(total),
                        range_start: partial.then_some(start),
                    })
                }
                MediaRequest::ObjectChunk {
                    chunk_index,
                    max_bytes,
                } => {
                    let bytes = Bytes::from(format!("chunk-{chunk_index}"));
                    if bytes.len() as u64 > max_bytes {
                        return Err(PublicWebViewerError::Backend);
                    }
                    Ok(StagedChunk {
                        bytes,
                        content_type: "application/octet-stream".to_string(),
                        total_len: None,
                        range_start: None,
                    })
                }
            }
        }

        async fn resolve_custody_mint(
            &self,
            _scope: CustodySessionScope<'_>,
            asset: &ViewerChainAsset,
            expected_chain_id: u64,
            now: u64,
        ) -> Result<String, PublicWebViewerError> {
            // This Home's own mint of token 44, still finalizing.
            if expected_chain_id == 8453
                && asset.ledger == CUSTODY_LEDGER
                && asset.token_id == "0x2c"
            {
                return Err(PublicWebViewerError::pending_finality(now + 601, now));
            }
            if expected_chain_id != 8453
                || asset.ledger != CUSTODY_LEDGER
                || asset.token_id != CUSTODY_TOKEN_ID_HEX
            {
                return Err(PublicWebViewerError::NotListedHere);
            }
            if asset
                .metadata_uri
                .as_deref()
                .is_some_and(|uri| uri != CUSTODY_TOKEN_URI)
            {
                return Err(PublicWebViewerError::Forbidden);
            }
            Ok(CUSTODY_MINT.to_string())
        }

        async fn prepare_custody_viewer(
            &self,
            wallet: &str,
            mint_id: &str,
            now: u64,
            session_ttl_secs: u64,
            _expected_chain_id: u64,
            _limits: PendingLimits,
        ) -> Result<CustodyPrepareResult, PublicWebViewerError> {
            if !self.owner.load(Ordering::Acquire) {
                return Err(PublicWebViewerError::Forbidden);
            }
            let counter = self.custody_counter.fetch_add(1, Ordering::AcqRel);
            let prepare_id = format!("{counter:064x}");
            let signing_message =
                format!("ElastOS public custody view\nWallet: {wallet}\nMint ID: {mint_id}");
            let expires_at = now.saturating_add(session_ttl_secs);
            self.custody_pending.lock().unwrap().insert(
                prepare_id.clone(),
                MockCustodyPending {
                    wallet: wallet.to_string(),
                    mint_id: mint_id.to_string(),
                    signing_message: signing_message.clone(),
                    expires_at,
                },
            );
            Ok(CustodyPrepareResult {
                prepare_id,
                signing_message,
                expires_at,
            })
        }

        async fn open_custody_viewer(
            &self,
            prepare_id: &str,
            signature: &str,
            session: CustodySessionScope<'_>,
            now: u64,
        ) -> Result<CustodyOpenResult, PublicWebViewerError> {
            let pending = {
                let mut pending = self.custody_pending.lock().unwrap();
                let entry = pending
                    .get(prepare_id)
                    .ok_or(PublicWebViewerError::Unauthorized)?;
                if !session.covers(&entry.wallet, &entry.mint_id) {
                    return Err(PublicWebViewerError::Forbidden);
                }
                pending.remove(prepare_id).expect("entry present")
            };
            if pending.expires_at <= now
                || recover_wallet_strict(&pending.signing_message, signature)? != pending.wallet
            {
                return Err(PublicWebViewerError::Unauthorized);
            }
            let viewer_handle = format!(
                "{:064x}",
                self.custody_counter.fetch_add(1, Ordering::AcqRel)
            );
            self.custody_sessions.lock().unwrap().insert(
                viewer_handle.clone(),
                (pending.wallet.clone(), pending.mint_id.clone()),
            );
            Ok(CustodyOpenResult {
                wallet: pending.wallet,
                mint_id: pending.mint_id,
                viewer_handle,
                expires_at: pending.expires_at,
                content_kind: "media".to_string(),
                part_count: 4,
                content: ViewerContentDescription {
                    mime_type: "video/mp4".to_string(),
                    codecs: None,
                    total_bytes: None,
                    renditions: vec![
                        ViewerRendition {
                            rendition: 0,
                            mime_type: "video/mp4".to_string(),
                            codecs: "avc1.640028".to_string(),
                            segment_count: 1,
                        },
                        ViewerRendition {
                            rendition: 1,
                            mime_type: "audio/mp4".to_string(),
                            codecs: "mp4a.40.2".to_string(),
                            segment_count: 1,
                        },
                    ],
                },
            })
        }

        async fn read_custody_viewer(
            &self,
            wallet: &str,
            mint_id: &str,
            viewer_handle: &str,
            part: CustodyPartRequest,
            max_bytes: u64,
            _now: u64,
        ) -> Result<StagedChunk, PublicWebViewerError> {
            let sessions = self.custody_sessions.lock().unwrap();
            if sessions.get(viewer_handle) != Some(&(wallet.to_string(), mint_id.to_string())) {
                return Err(PublicWebViewerError::Unauthorized);
            }
            let (bytes, content_type) = match part {
                CustodyPartRequest::MediaInit { .. } => {
                    (Bytes::from_static(b"abcdefgh"), "video/mp4")
                }
                CustodyPartRequest::MediaSegment { index, rendition } => (
                    Bytes::from(format!("segment-{rendition:?}-{index}")),
                    "video/mp4",
                ),
                CustodyPartRequest::ObjectChunk { chunk_index } => (
                    Bytes::from(format!("chunk-{chunk_index}")),
                    "application/octet-stream",
                ),
            };
            if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max_bytes {
                return Err(PublicWebViewerError::Capacity);
            }
            Ok(StagedChunk {
                bytes,
                content_type: content_type.to_string(),
                total_len: None,
                range_start: None,
            })
        }

        async fn close_custody_viewer(
            &self,
            wallet: &str,
            mint_id: &str,
            viewer_handle: &str,
        ) -> Result<(), PublicWebViewerError> {
            let mut sessions = self.custody_sessions.lock().unwrap();
            if sessions.get(viewer_handle) != Some(&(wallet.to_string(), mint_id.to_string())) {
                return Err(PublicWebViewerError::Unauthorized);
            }
            sessions.remove(viewer_handle);
            Ok(())
        }
    }

    fn enabled_config() -> PublicWebViewerConfig {
        PublicWebViewerConfig {
            enabled: true,
            allowed_web_origins: vec![ORIGIN_VALUE.to_string()],
            ..PublicWebViewerConfig::default()
        }
    }

    fn peer(last: u8) -> SocketAddr {
        SocketAddr::from(([192, 0, 2, last], 4100))
    }

    fn wallet_key(byte: u8) -> (SigningKey, String) {
        let key = SigningKey::from_bytes((&[byte; 32]).into()).unwrap();
        let point = key.verifying_key().to_sec1_point(false);
        let wallet = format!(
            "0x{}",
            hex::encode(&Keccak256::digest(&point.as_bytes()[1..])[12..])
        );
        (key, wallet)
    }

    fn sign(key: &SigningKey, message: &str) -> String {
        let hash = elastos_runtime::auth::ethereum_signed_message_hash(message.as_bytes());
        let (signature, recovery_id) = key.sign_prehash_recoverable(&hash);
        let mut bytes = signature.to_bytes().to_vec();
        bytes.push(recovery_id.to_byte() + 27);
        format!("0x{}", hex::encode(bytes))
    }

    fn high_s_signature(key: &SigningKey, message: &str) -> String {
        let low_s = sign(key, message);
        let mut bytes = hex::decode(low_s.trim_start_matches("0x")).unwrap();
        let order = hex::decode("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141")
            .unwrap();
        let mut borrow = 0i16;
        for index in (0..32).rev() {
            let difference = order[index] as i16 - bytes[32 + index] as i16 - borrow;
            if difference < 0 {
                bytes[32 + index] = (difference + 256) as u8;
                borrow = 1;
            } else {
                bytes[32 + index] = difference as u8;
                borrow = 0;
            }
        }
        assert_eq!(borrow, 0);
        bytes[64] = match bytes[64] {
            27 => 28,
            28 => 27,
            recovery_id => panic!("unexpected recovery id {recovery_id}"),
        };
        let parsed = k256::ecdsa::Signature::try_from(&bytes[..64]).unwrap();
        assert!(parsed.normalize_s() != parsed);
        format!("0x{}", hex::encode(bytes))
    }

    fn json_request(
        uri: &str,
        body: serde_json::Value,
        origin: &str,
        address: SocketAddr,
    ) -> Request<Body> {
        Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(ORIGIN, origin)
            .header(CONTENT_TYPE, "application/json")
            .extension(ConnectInfo(address))
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap()
    }

    fn authed_json_request(
        uri: &str,
        token: &str,
        body: serde_json::Value,
        origin: &str,
        address: SocketAddr,
    ) -> Request<Body> {
        let mut request = json_request(uri, body, origin, address);
        request.headers_mut().insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
        );
        request
    }

    fn stream_request(
        uri: &str,
        token: &str,
        address: SocketAddr,
        range: Option<&str>,
    ) -> Request<Body> {
        let mut request = Request::builder()
            .method(Method::GET)
            .uri(uri)
            .header(ORIGIN, ORIGIN_VALUE)
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .extension(ConnectInfo(address));
        if let Some(range) = range {
            request = request.header(RANGE, range);
        }
        request.body(Body::empty()).unwrap()
    }

    fn health_request(address: SocketAddr) -> Request<Body> {
        Request::builder()
            .method(Method::GET)
            .uri("/health")
            .header(ORIGIN, ORIGIN_VALUE)
            .extension(ConnectInfo(address))
            .body(Body::empty())
            .unwrap()
    }

    async fn response_json<T: for<'de> Deserialize<'de>>(response: Response) -> T {
        let body = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    async fn challenge_for(
        app: &Router,
        wallet: &str,
        mint_id: Option<&str>,
        address: SocketAddr,
    ) -> ChallengeResponse {
        let response = app
            .clone()
            .oneshot(json_request(
                "/siwe/challenge",
                json!({ "wallet": wallet, "mint_id": mint_id }),
                ORIGIN_VALUE,
                address,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        response_json(response).await
    }

    async fn verify_for(
        app: &Router,
        key: &SigningKey,
        challenge: &ChallengeResponse,
        mint_id: Option<&str>,
        address: SocketAddr,
    ) -> Response {
        app.clone()
            .oneshot(json_request(
                "/siwe/verify",
                json!({
                    "message": challenge.message,
                    "signature": sign(key, &challenge.message),
                    "mint_id": mint_id,
                }),
                ORIGIN_VALUE,
                address,
            ))
            .await
            .unwrap()
    }

    fn app_and_state(
        config: PublicWebViewerConfig,
        backend: Arc<MockBackend>,
        now: Arc<AtomicU64>,
    ) -> (Router, Arc<ViewerState>) {
        let clock: Arc<Clock> = {
            let now = Arc::clone(&now);
            Arc::new(move || now.load(Ordering::Acquire))
        };
        let state = ViewerState::new(config, backend, clock).unwrap();
        (router_from_state(Arc::clone(&state)), state)
    }

    fn direct_token(state: &ViewerState, wallet: &str, mint_id: &str) -> String {
        state.issue_token(wallet, Some(mint_id)).unwrap()
    }

    #[tokio::test]
    async fn disabled_by_default_is_fail_closed() {
        let config = PublicWebViewerConfig::default();
        assert!(!config.enabled);
        let app = router(config, MockBackend::new(true)).unwrap();
        for (method, uri) in [
            (Method::GET, "/health"),
            (Method::POST, "/siwe/challenge"),
            (Method::POST, "/custody/prepare"),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(uri)
                        .extension(ConnectInfo(peer(1)))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{uri}");
            assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
            assert_eq!(response.headers()["x-content-type-options"], "nosniff");
            assert!(!response
                .headers()
                .contains_key("access-control-allow-origin"));
        }
    }

    #[tokio::test]
    async fn cors_is_exact_scoped_and_rejects_wildcards() {
        let app = router(enabled_config(), MockBackend::new(true)).unwrap();
        let preflight = |origin: &'static str| {
            Request::builder()
                .method(Method::OPTIONS)
                .uri("/siwe/challenge")
                .header(ORIGIN, origin)
                .header("access-control-request-method", "POST")
                .header("access-control-request-headers", "Content-Type")
                .extension(ConnectInfo(peer(1)))
                .body(Body::empty())
                .unwrap()
        };
        let allowed = app.clone().oneshot(preflight(ORIGIN_VALUE)).await.unwrap();
        assert_eq!(allowed.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            allowed.headers()["access-control-allow-origin"],
            ORIGIN_VALUE
        );
        assert_eq!(allowed.headers()[VARY], "Origin");
        assert!(!allowed
            .headers()
            .contains_key("access-control-allow-credentials"));
        for origin in ["https://evil.example", "http://base.ela.city", "*"] {
            let denied = app.clone().oneshot(preflight(origin)).await.unwrap();
            assert_eq!(denied.status(), StatusCode::FORBIDDEN);
            assert!(!denied.headers().contains_key("access-control-allow-origin"));
        }
        for request in [
            Request::builder()
                .method(Method::OPTIONS)
                .uri("/siwe/challenge")
                .header(ORIGIN, ORIGIN_VALUE)
                .extension(ConnectInfo(peer(1)))
                .body(Body::empty())
                .unwrap(),
            Request::builder()
                .method(Method::OPTIONS)
                .uri("/media/mint")
                .header(ORIGIN, ORIGIN_VALUE)
                .header("access-control-request-method", "POST")
                .extension(ConnectInfo(peer(1)))
                .body(Body::empty())
                .unwrap(),
        ] {
            let denied = app.clone().oneshot(request).await.unwrap();
            assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        }
        for (method, uri) in [
            (Method::GET, "/health"),
            (Method::POST, "/siwe/challenge"),
            (Method::POST, "/siwe/verify"),
            (Method::POST, "/custody/prepare"),
            (Method::POST, "/custody/open"),
            (Method::POST, "/custody/close"),
            (Method::GET, "/media/mint"),
            (Method::GET, "/object/mint/0"),
        ] {
            let denied = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(uri)
                        .header(ORIGIN, "https://evil.example")
                        .extension(ConnectInfo(peer(1)))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(denied.status(), StatusCode::FORBIDDEN, "{uri}");
            assert!(!denied.headers().contains_key("access-control-allow-origin"));
        }
        let missing_origin = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/media/mint")
                    .extension(ConnectInfo(peer(1)))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing_origin.status(), StatusCode::FORBIDDEN);
        let mut wildcard = enabled_config();
        wildcard.allowed_web_origins = vec!["*".to_string()];
        assert!(matches!(
            router(wildcard, MockBackend::new(true)),
            Err(PublicWebViewerError::InvalidConfig(_))
        ));
        let mut mismatched_domain = enabled_config();
        mismatched_domain.siwe_domain = "other.example".to_string();
        assert!(matches!(
            router(mismatched_domain, MockBackend::new(true)),
            Err(PublicWebViewerError::InvalidConfig(_))
        ));
    }

    #[tokio::test]
    async fn real_siwe_flow_rejects_replay_wrong_fields_and_non_owner() {
        let (key, wallet) = wallet_key(7);
        let backend = MockBackend::new(true);
        let app = router(enabled_config(), backend.clone()).unwrap();
        let challenge = challenge_for(&app, &wallet, Some(MINT), peer(1)).await;
        let verified = verify_for(&app, &key, &challenge, Some(MINT), peer(1)).await;
        assert_eq!(verified.status(), StatusCode::OK);
        let session: VerifyResponse = response_json(verified).await;
        assert!(!session.token.is_empty());

        let replay = verify_for(&app, &key, &challenge, Some(MINT), peer(1)).await;
        assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);

        let fresh = challenge_for(&app, &wallet, Some(MINT), peer(2)).await;
        let mut bad_signature = sign(&key, &fresh.message);
        bad_signature.replace_range(bad_signature.len() - 2.., "1d");
        let denied = app
            .clone()
            .oneshot(json_request(
                "/siwe/verify",
                json!({
                    "message": fresh.message,
                    "signature": bad_signature,
                    "mint_id": MINT,
                }),
                ORIGIN_VALUE,
                peer(2),
            ))
            .await
            .unwrap();
        assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);

        for (needle, replacement) in [
            ("base.ela.city wants", "evil.example wants"),
            ("Chain ID: 8453", "Chain ID: 1"),
            ("URI: https://base.ela.city", "URI: https://other.example"),
        ] {
            let fresh = challenge_for(&app, &wallet, Some(MINT), peer(2)).await;
            let message = fresh.message.replace(needle, replacement);
            let denied = app
                .clone()
                .oneshot(json_request(
                    "/siwe/verify",
                    json!({
                        "message": message,
                        "signature": sign(&key, &message),
                        "mint_id": MINT,
                    }),
                    ORIGIN_VALUE,
                    peer(2),
                ))
                .await
                .unwrap();
            assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
        }

        backend.owner.store(false, Ordering::Release);
        let fresh = challenge_for(&app, &wallet, Some(MINT), peer(3)).await;
        let denied = verify_for(&app, &key, &fresh, Some(MINT), peer(3)).await;
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn siwe_verify_rejects_malleable_high_s_signature() {
        let (key, wallet) = wallet_key(17);
        let app = router(enabled_config(), MockBackend::new(true)).unwrap();
        let challenge = challenge_for(&app, &wallet, Some(MINT), peer(1)).await;
        let denied = app
            .oneshot(json_request(
                "/siwe/verify",
                json!({
                    "message": challenge.message,
                    "signature": high_s_signature(&key, &challenge.message),
                    "mint_id": MINT,
                }),
                ORIGIN_VALUE,
                peer(1),
            ))
            .await
            .unwrap();
        assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
    }

    /// #729: the 13:27 trace at the default limits. Sign-in, prepare and open,
    /// a 34-read fill in 2 s, then a read a second for 2 minutes: custody
    /// reads spend neither minute counter, and the control counter still
    /// refuses at its limit.
    #[tokio::test]
    async fn custody_reads_spend_no_minute_budget_and_control_still_does() {
        let now = Arc::new(AtomicU64::new(1_800_000_000));
        let (app, state) =
            app_and_state(enabled_config(), MockBackend::new(true), Arc::clone(&now));
        let config = enabled_config();
        assert_eq!(config.per_wallet_requests_per_min, 60);
        let (key, wallet) = wallet_key(24);
        let address = peer(9);

        let challenge = challenge_for(&app, &wallet, None, address).await;
        assert_eq!(
            verify_for(&app, &key, &challenge, None, address)
                .await
                .status(),
            StatusCode::OK
        );
        let session = state.issue_token(&wallet, None).unwrap();
        now.store(1_800_000_001, Ordering::Release);
        let prepared = app
            .clone()
            .oneshot(authed_json_request(
                "/custody/prepare",
                &session,
                json!({ "wallet": wallet, "mint_id": CUSTODY_MINT }),
                ORIGIN_VALUE,
                address,
            ))
            .await
            .unwrap();
        assert_eq!(prepared.status(), StatusCode::OK);
        let prepared: CustodyPrepareResponse = response_json(prepared).await;
        now.store(1_800_000_006, Ordering::Release);
        let opened = app
            .clone()
            .oneshot(authed_json_request(
                "/custody/open",
                &session,
                json!({
                    "prepare_id": prepared.prepare_id,
                    "signature": sign(&key, &prepared.signing_message),
                }),
                ORIGIN_VALUE,
                address,
            ))
            .await
            .unwrap();
        assert_eq!(opened.status(), StatusCode::OK);
        let opened: CustodyOpenResponse = response_json(opened).await;

        let read = |part: String, rendition: u8| {
            let app = app.clone();
            let token = opened.token.clone();
            async move {
                app.oneshot(stream_request(
                    &format!("/media/{CUSTODY_MINT}?part={part}&rendition={rendition}"),
                    &token,
                    address,
                    None,
                ))
                .await
                .unwrap()
                .status()
            }
        };
        // The fill: both inits, then 16 segments per rendition, in 2 s.
        let mut fill = vec![read("init".into(), 0).await, read("init".into(), 1).await];
        for index in 0..16u32 {
            now.store(1_800_000_006 + u64::from(index / 8), Ordering::Release);
            for rendition in 0..2 {
                fill.push(read(index.to_string(), rendition).await);
            }
        }
        assert_eq!(fill.len(), 34);
        assert!(
            fill.iter().all(|status| *status == StatusCode::OK),
            "{fill:?}"
        );
        // Then a read a second, alternating renditions, for 2 minutes.
        for second in 0..120u32 {
            now.store(1_800_000_008 + u64::from(second), Ordering::Release);
            let status = read((16 + second / 2).to_string(), (second % 2) as u8).await;
            assert_eq!(status, StatusCode::OK, "read at second {second}");
        }

        // In this same minute, after its reads, the control counter still
        // allows exactly its limit and then refuses.
        let control = |prepare_id: String| {
            let app = app.clone();
            let session = session.clone();
            async move {
                app.oneshot(authed_json_request(
                    "/custody/open",
                    &session,
                    json!({ "prepare_id": prepare_id, "signature": "00" }),
                    ORIGIN_VALUE,
                    address,
                ))
                .await
                .unwrap()
                .status()
            }
        };
        for attempt in 0..config.per_wallet_requests_per_min {
            let status = control(format!("{attempt:064x}")).await;
            assert_ne!(status, StatusCode::TOO_MANY_REQUESTS, "control {attempt}");
        }
        assert_eq!(
            control(format!("{:064x}", u32::MAX)).await,
            StatusCode::TOO_MANY_REQUESTS
        );
    }

    #[tokio::test]
    async fn custody_flow_is_single_use_bounded_and_revoked_on_close() {
        let now = Arc::new(AtomicU64::new(1_800_000_000));
        let backend = MockBackend::new(true);
        let (app, state) = app_and_state(enabled_config(), backend.clone(), now);
        let (key, wallet) = wallet_key(23);
        let session = state.issue_token(&wallet, None).unwrap();

        let wrong_origin = app
            .clone()
            .oneshot(authed_json_request(
                "/custody/prepare",
                &session,
                json!({ "wallet": wallet, "mint_id": CUSTODY_MINT }),
                "https://evil.example",
                peer(1),
            ))
            .await
            .unwrap();
        assert_eq!(wrong_origin.status(), StatusCode::FORBIDDEN);

        let prepare_response = app
            .clone()
            .oneshot(authed_json_request(
                "/custody/prepare",
                &session,
                json!({ "wallet": wallet, "mint_id": CUSTODY_MINT }),
                ORIGIN_VALUE,
                peer(1),
            ))
            .await
            .unwrap();
        assert_eq!(prepare_response.status(), StatusCode::OK);
        let prepared: CustodyPrepareResponse = response_json(prepare_response).await;

        let high_s_prepare_response = app
            .clone()
            .oneshot(authed_json_request(
                "/custody/prepare",
                &session,
                json!({ "wallet": wallet, "mint_id": CUSTODY_MINT }),
                ORIGIN_VALUE,
                peer(1),
            ))
            .await
            .unwrap();
        let high_s_prepared: CustodyPrepareResponse = response_json(high_s_prepare_response).await;
        let high_s = app
            .clone()
            .oneshot(authed_json_request(
                "/custody/open",
                &session,
                json!({
                    "prepare_id": high_s_prepared.prepare_id,
                    "signature": high_s_signature(&key, &high_s_prepared.signing_message),
                }),
                ORIGIN_VALUE,
                peer(1),
            ))
            .await
            .unwrap();
        assert_eq!(high_s.status(), StatusCode::UNAUTHORIZED);
        let consumed_after_high_s = app
            .clone()
            .oneshot(authed_json_request(
                "/custody/open",
                &session,
                json!({
                    "prepare_id": high_s_prepared.prepare_id,
                    "signature": sign(&key, &high_s_prepared.signing_message),
                }),
                ORIGIN_VALUE,
                peer(1),
            ))
            .await
            .unwrap();
        assert_eq!(consumed_after_high_s.status(), StatusCode::UNAUTHORIZED);

        let open_response = app
            .clone()
            .oneshot(authed_json_request(
                "/custody/open",
                &session,
                json!({
                    "prepare_id": prepared.prepare_id,
                    "signature": sign(&key, &prepared.signing_message),
                }),
                ORIGIN_VALUE,
                peer(1),
            ))
            .await
            .unwrap();
        assert_eq!(open_response.status(), StatusCode::OK);
        let opened: CustodyOpenResponse = response_json(open_response).await;
        assert_eq!(opened.content_kind, "media");
        assert_eq!(opened.part_count, 4);

        let replay = app
            .clone()
            .oneshot(authed_json_request(
                "/custody/open",
                &session,
                json!({
                    "prepare_id": prepared.prepare_id,
                    "signature": sign(&key, &prepared.signing_message),
                }),
                ORIGIN_VALUE,
                peer(1),
            ))
            .await
            .unwrap();
        assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);

        let object = app
            .clone()
            .oneshot(stream_request(
                &format!("/object/{CUSTODY_MINT}/3"),
                &opened.token,
                peer(2),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(object.status(), StatusCode::OK);
        assert_eq!(object.headers()[CACHE_CONTROL], "no-store");
        assert_eq!(object.headers()["x-content-type-options"], "nosniff");
        assert_eq!(to_bytes(object.into_body(), 64).await.unwrap(), "chunk-3");

        let media = app
            .clone()
            .oneshot(stream_request(
                &format!("/media/{CUSTODY_MINT}?part=init"),
                &opened.token,
                peer(2),
                Some("bytes=2-4"),
            ))
            .await
            .unwrap();
        assert_eq!(media.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(media.headers()[ACCEPT_RANGES], "bytes");
        assert_eq!(media.headers()[CONTENT_RANGE], "bytes 2-4/8");
        assert_eq!(media.headers()[CACHE_CONTROL], "no-store");
        assert_eq!(media.headers()["x-content-type-options"], "nosniff");
        assert_eq!(to_bytes(media.into_body(), 64).await.unwrap(), "cde");

        let dash = app
            .clone()
            .oneshot(stream_request(
                &format!("/media/{CUSTODY_MINT}?part=1&rendition=0"),
                &opened.token,
                peer(2),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(dash.status(), StatusCode::OK);
        assert_eq!(
            to_bytes(dash.into_body(), 64).await.unwrap(),
            "segment-Some(0)-1"
        );

        let close = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/custody/close")
                    .header(ORIGIN, ORIGIN_VALUE)
                    .header(AUTHORIZATION, format!("Bearer {}", opened.token))
                    .extension(ConnectInfo(peer(2)))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(close.status(), StatusCode::NO_CONTENT);
        let closed_read = app
            .clone()
            .oneshot(stream_request(
                &format!("/object/{CUSTODY_MINT}/0"),
                &opened.token,
                peer(2),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(closed_read.status(), StatusCode::UNAUTHORIZED);

        backend.owner.store(false, Ordering::Release);
        let non_owner = app
            .oneshot(authed_json_request(
                "/custody/prepare",
                &session,
                json!({ "wallet": wallet, "mint_id": CUSTODY_MINT }),
                ORIGIN_VALUE,
                peer(3),
            ))
            .await
            .unwrap();
        assert_eq!(non_owner.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn prepare_by_chain_asset_and_open_return_every_contract_b_field() {
        let clock = 1_800_000_000;
        let now = Arc::new(AtomicU64::new(clock));
        // The local PoC: the marketplace at https://localhost:3000 signs in
        // with that origin's authority as its SIWE domain.
        let mut config = enabled_config();
        config.allowed_web_origins = vec!["https://localhost:3000".to_string()];
        config.siwe_domain = "localhost:3000".to_string();
        config.validate().unwrap();
        let origin = "https://localhost:3000";
        let (app, _state) = app_and_state(config, MockBackend::new(true), now);
        let (key, wallet) = wallet_key(29);

        // Login responses carry the gateway clock.
        let challenge = app
            .clone()
            .oneshot(json_request(
                "/siwe/challenge",
                json!({ "wallet": wallet }),
                origin,
                peer(1),
            ))
            .await
            .unwrap();
        assert_eq!(challenge.status(), StatusCode::OK);
        let challenge: ChallengeResponse = response_json(challenge).await;
        assert_eq!(challenge.server_time, clock);
        assert!(challenge
            .message
            .starts_with("localhost:3000 wants you to sign in"));
        let verified = app
            .clone()
            .oneshot(json_request(
                "/siwe/verify",
                json!({
                    "message": challenge.message,
                    "signature": sign(&key, &challenge.message),
                }),
                origin,
                peer(1),
            ))
            .await
            .unwrap();
        assert_eq!(verified.status(), StatusCode::OK);
        let verified: serde_json::Value = response_json(verified).await;
        assert_eq!(verified["server_time"], json!(clock));
        let session = verified["token"].as_str().unwrap().to_string();

        let prepare = |body: serde_json::Value| {
            authed_json_request("/custody/prepare", &session, body, origin, peer(1))
        };
        // A decimal token id names the listing's `0x2a`; the ledger in any case.
        let response = app
            .clone()
            .oneshot(prepare(json!({
                "wallet": wallet,
                "ledger": CUSTODY_LEDGER.to_ascii_uppercase().replace("0X", "0x"),
                "token_id": "42",
                "metadata_uri": CUSTODY_TOKEN_URI,
            })))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let prepared: serde_json::Value = response_json(response).await;
        assert_eq!(prepared["mint_id"], json!(CUSTODY_MINT));
        assert_eq!(prepared["server_time"], json!(clock));

        // Every other 404 keeps its plain body.
        let plain = PublicWebViewerError::NotFound.response();
        assert_eq!(plain.status(), StatusCode::NOT_FOUND);
        let plain: serde_json::Value = response_json(plain).await;
        assert_eq!(plain, json!({ "error": "not found" }));

        // Minutes are rounded up and never below one.
        for (ready_in, minutes) in [(1, 1), (60, 1), (61, 2), (601, 11)] {
            assert_eq!(
                PublicWebViewerError::pending_finality(1_000 + ready_in, 1_000),
                PublicWebViewerError::PendingFinality {
                    ready_at: 1_000 + ready_in,
                    minutes
                }
            );
        }
        assert_eq!(
            PublicWebViewerError::pending_finality(900, 1_000).to_string(),
            "still finalizing on the network, ready in about 1 minute"
        );

        // A session whose rights were lost mid-viewing ends with a stable code;
        // a plain denial keeps its plain body.
        let ended = PublicWebViewerError::AccessEnded.response();
        assert_eq!(ended.status(), StatusCode::FORBIDDEN);
        let ended: serde_json::Value = response_json(ended).await;
        assert_eq!(
            ended,
            json!({ "error": "access denied", "code": "access_ended" })
        );
        let denied: serde_json::Value =
            response_json(PublicWebViewerError::Forbidden.response()).await;
        assert_eq!(denied, json!({ "error": "access denied" }));

        // An item this Home does not list keeps its 404 and says why, with
        // what to do, naming nothing else (no Homes, pools or listings).
        let unlisted = app
            .clone()
            .oneshot(prepare(
                json!({ "wallet": wallet, "ledger": CUSTODY_LEDGER, "token_id": "43" }),
            ))
            .await
            .unwrap();
        assert_eq!(unlisted.status(), StatusCode::NOT_FOUND);
        let unlisted: serde_json::Value = response_json(unlisted).await;
        assert_eq!(unlisted["error"], json!("not found"));
        assert_eq!(unlisted["code"], json!("item_not_listed_here"));

        // This Home's own item still finalizing: 409 with when to ask again,
        // and only to a signed-in caller.
        let pending_body = json!({ "wallet": wallet, "ledger": CUSTODY_LEDGER, "token_id": "44" });
        let anonymous = app
            .clone()
            .oneshot(json_request(
                "/custody/prepare",
                pending_body.clone(),
                origin,
                peer(1),
            ))
            .await
            .unwrap();
        assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
        let pending = app.clone().oneshot(prepare(pending_body)).await.unwrap();
        assert_eq!(pending.status(), StatusCode::CONFLICT);
        let pending: serde_json::Value = response_json(pending).await;
        assert_eq!(
            pending,
            json!({
                "error": "still finalizing on the network, ready in about 11 minutes",
                "code": "pending_finality",
                "ready_at": clock + 601,
            })
        );
        assert!(unlisted["hint"].as_str().unwrap().contains("Add listing"));
        assert_eq!(unlisted.as_object().unwrap().len(), 3, "{unlisted}");

        // Unknown items, a different token URI and malformed names stay closed.
        for (body, status) in [
            (
                json!({ "wallet": wallet, "ledger": CUSTODY_LEDGER, "token_id": "43" }),
                StatusCode::NOT_FOUND,
            ),
            (
                json!({
                    "wallet": wallet, "ledger": CUSTODY_LEDGER, "token_id": "42",
                    "metadata_uri": "ipfs://another",
                }),
                StatusCode::FORBIDDEN,
            ),
            (
                json!({ "wallet": wallet, "ledger": CUSTODY_LEDGER, "token_id": "0x2a" }),
                StatusCode::BAD_REQUEST,
            ),
            (
                json!({
                    "wallet": wallet, "mint_id": CUSTODY_MINT,
                    "ledger": CUSTODY_LEDGER, "token_id": "42",
                }),
                StatusCode::BAD_REQUEST,
            ),
            (
                json!({ "wallet": wallet, "ledger": CUSTODY_LEDGER, "token_id": "42", "chain": 1 }),
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
        ] {
            let refused = app.clone().oneshot(prepare(body.clone())).await.unwrap();
            assert_eq!(refused.status(), status, "{body}");
        }

        let response = app
            .clone()
            .oneshot(authed_json_request(
                "/custody/open",
                &session,
                json!({
                    "prepare_id": prepared["prepare_id"],
                    "signature": sign(&key, prepared["signing_message"].as_str().unwrap()),
                }),
                origin,
                peer(1),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let opened: serde_json::Value = response_json(response).await;
        assert_eq!(opened["server_time"], json!(clock));
        assert_eq!(opened["mint_id"], json!(CUSTODY_MINT));
        assert_eq!(opened["content_kind"], json!("media"));
        assert_eq!(opened["part_count"], json!(4));
        assert_eq!(opened["mime_type"], json!("video/mp4"));
        // Null and empty values are still sent: the browser requires every key.
        let keys = opened.as_object().unwrap();
        for key in ["codecs", "total_bytes", "renditions"] {
            assert!(keys.contains_key(key), "{key} is missing");
        }
        assert_eq!(opened["codecs"], serde_json::Value::Null);
        assert_eq!(opened["total_bytes"], serde_json::Value::Null);
        assert_eq!(
            opened["renditions"],
            json!([
                {"rendition": 0, "mime_type": "video/mp4", "codecs": "avc1.640028", "segment_count": 1},
                {"rendition": 1, "mime_type": "audio/mp4", "codecs": "mp4a.40.2", "segment_count": 1},
            ])
        );

        // The browser origin preflights every call with both headers.
        let preflight = Request::builder()
            .method(Method::OPTIONS)
            .uri("/custody/prepare")
            .header(ORIGIN, "https://localhost:3000")
            .header("access-control-request-method", "POST")
            .header(
                "access-control-request-headers",
                "authorization,content-type",
            )
            .extension(ConnectInfo(peer(1)))
            .body(Body::empty())
            .unwrap();
        let preflight = app.clone().oneshot(preflight).await.unwrap();
        assert_eq!(preflight.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            preflight.headers()["access-control-allow-origin"],
            "https://localhost:3000"
        );
    }

    #[tokio::test]
    async fn custody_prepare_and_open_require_the_buyer_session() {
        const OTHER_CUSTODY_MINT: &str =
            "2222222222222222222222222222222222222222222222222222222222222222";
        let now = Arc::new(AtomicU64::new(1_800_000_000));
        let backend = MockBackend::new(true);
        let (app, state) = app_and_state(enabled_config(), backend.clone(), now);
        let (key, wallet) = wallet_key(41);
        let (_, other_wallet) = wallet_key(42);
        let session = state.issue_token(&wallet, None).unwrap();
        let scoped_session = state.issue_token(&wallet, Some(CUSTODY_MINT)).unwrap();
        let other_mint_session = state
            .issue_token(&wallet, Some(OTHER_CUSTODY_MINT))
            .unwrap();
        let other_wallet_session = state.issue_token(&other_wallet, None).unwrap();
        let prepare_body = json!({ "wallet": wallet, "mint_id": CUSTODY_MINT });

        // prepare: no bearer, a malformed bearer, another wallet, another mint.
        let missing = app
            .clone()
            .oneshot(json_request(
                "/custody/prepare",
                prepare_body.clone(),
                ORIGIN_VALUE,
                peer(1),
            ))
            .await
            .unwrap();
        assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);
        assert!(missing.headers().contains_key(WWW_AUTHENTICATE));
        for (token, expected) in [
            ("not-a-token", StatusCode::UNAUTHORIZED),
            (other_wallet_session.as_str(), StatusCode::FORBIDDEN),
            (other_mint_session.as_str(), StatusCode::FORBIDDEN),
        ] {
            let denied = app
                .clone()
                .oneshot(authed_json_request(
                    "/custody/prepare",
                    token,
                    prepare_body.clone(),
                    ORIGIN_VALUE,
                    peer(1),
                ))
                .await
                .unwrap();
            assert_eq!(denied.status(), expected);
        }
        assert!(backend.custody_pending.lock().unwrap().is_empty());

        // A wallet-wide and a matching mint-scoped session both prepare.
        let prepare = |token: String| {
            let app = app.clone();
            let body = prepare_body.clone();
            async move {
                let response = app
                    .oneshot(authed_json_request(
                        "/custody/prepare",
                        &token,
                        body,
                        ORIGIN_VALUE,
                        peer(1),
                    ))
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::OK);
                response_json::<CustodyPrepareResponse>(response).await
            }
        };
        let prepared = prepare(scoped_session.clone()).await;
        let open_body = json!({
            "prepare_id": prepared.prepare_id,
            "signature": sign(&key, &prepared.signing_message),
        });

        // open: refused before the prepare is used, so the buyer can still open it.
        let missing = app
            .clone()
            .oneshot(json_request(
                "/custody/open",
                open_body.clone(),
                ORIGIN_VALUE,
                peer(1),
            ))
            .await
            .unwrap();
        assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);
        let custody_token = {
            let opened = app
                .clone()
                .oneshot(authed_json_request(
                    "/custody/open",
                    &scoped_session,
                    open_body,
                    ORIGIN_VALUE,
                    peer(1),
                ))
                .await
                .unwrap();
            assert_eq!(opened.status(), StatusCode::OK);
            response_json::<CustodyOpenResponse>(opened).await.token
        };

        // A custody token is not a session: it neither prepares nor opens.
        let custody_as_session = app
            .clone()
            .oneshot(authed_json_request(
                "/custody/prepare",
                &custody_token,
                prepare_body.clone(),
                ORIGIN_VALUE,
                peer(1),
            ))
            .await
            .unwrap();
        assert_eq!(custody_as_session.status(), StatusCode::UNAUTHORIZED);

        // open with another wallet's or another mint's session is refused,
        // and nothing is opened for it.
        for (token, expected) in [
            (&other_wallet_session, StatusCode::FORBIDDEN),
            (&other_mint_session, StatusCode::FORBIDDEN),
            (&custody_token, StatusCode::UNAUTHORIZED),
        ] {
            let prepared = prepare(session.clone()).await;
            let sessions_before = backend.custody_sessions.lock().unwrap().len();
            let denied = app
                .clone()
                .oneshot(authed_json_request(
                    "/custody/open",
                    token,
                    json!({
                        "prepare_id": prepared.prepare_id,
                        "signature": sign(&key, &prepared.signing_message),
                    }),
                    ORIGIN_VALUE,
                    peer(1),
                ))
                .await
                .unwrap();
            assert_eq!(denied.status(), expected);
            assert_eq!(
                backend.custody_sessions.lock().unwrap().len(),
                sessions_before
            );
        }
    }

    #[test]
    fn login_session_ttl_is_bounded_separately_from_custody_sessions() {
        for (ttl, valid) in [(0, false), (1, true), (3600, true), (3601, false)] {
            let config = PublicWebViewerConfig {
                login_session_ttl_secs: ttl,
                ..enabled_config()
            };
            assert_eq!(config.validate().is_ok(), valid, "login TTL {ttl}");
        }
        for (ttl, valid) in [(0, false), (1, true), (1800, true), (1801, false)] {
            let config = PublicWebViewerConfig {
                session_ttl_secs: ttl,
                ..enabled_config()
            };
            assert_eq!(config.validate().is_ok(), valid, "custody TTL {ttl}");
        }
    }

    /// The viewing length is defined once: the custody session default and
    /// cap are it, and the login is twice it, so one Continue costs one
    /// signature.
    #[test]
    fn session_and_login_lengths_derive_from_the_viewing_session() {
        use elastos_protected_content_contracts::VIEWING_SESSION_MAX_SECS;
        let defaults = PublicWebViewerConfig::default();
        assert_eq!(defaults.session_ttl_secs, VIEWING_SESSION_MAX_SECS);
        assert_eq!(
            defaults.login_session_ttl_secs,
            2 * VIEWING_SESSION_MAX_SECS
        );
        assert_eq!(MAX_SESSION_TTL_SECS, VIEWING_SESSION_MAX_SECS);
        assert_eq!(MAX_LOGIN_SESSION_TTL_SECS, 2 * VIEWING_SESSION_MAX_SECS);
    }

    #[tokio::test]
    async fn login_session_outlives_custody_sessions_and_then_expires() {
        let start = 1_800_000_000;
        let now = Arc::new(AtomicU64::new(start));
        let backend = MockBackend::new(true);
        // An operator may run custody sessions shorter than the cap; the login
        // keeps its derived default either way.
        let custody_ttl = 300;
        let login_ttl = MAX_LOGIN_SESSION_TTL_SECS;
        let config = PublicWebViewerConfig {
            session_ttl_secs: custody_ttl,
            ..enabled_config()
        };
        assert_eq!(config.login_session_ttl_secs, login_ttl);
        let (app, _) = app_and_state(config, backend, Arc::clone(&now));
        let (key, wallet) = wallet_key(51);

        let challenge = challenge_for(&app, &wallet, None, peer(1)).await;
        let verified = verify_for(&app, &key, &challenge, None, peer(1)).await;
        assert_eq!(verified.status(), StatusCode::OK);
        let verified: VerifyResponse = response_json(verified).await;
        assert_eq!(verified.expires_at, start + login_ttl);

        let prepare_and_open = |session: String| {
            let app = app.clone();
            let key = key.clone();
            let wallet = wallet.clone();
            async move {
                let prepared = app
                    .clone()
                    .oneshot(authed_json_request(
                        "/custody/prepare",
                        &session,
                        json!({ "wallet": wallet, "mint_id": CUSTODY_MINT }),
                        ORIGIN_VALUE,
                        peer(1),
                    ))
                    .await
                    .unwrap();
                if prepared.status() != StatusCode::OK {
                    return Err(prepared.status());
                }
                let prepared: CustodyPrepareResponse = response_json(prepared).await;
                let opened = app
                    .oneshot(authed_json_request(
                        "/custody/open",
                        &session,
                        json!({
                            "prepare_id": prepared.prepare_id,
                            "signature": sign(&key, &prepared.signing_message),
                        }),
                        ORIGIN_VALUE,
                        peer(1),
                    ))
                    .await
                    .unwrap();
                assert_eq!(opened.status(), StatusCode::OK);
                Ok(response_json::<CustodyOpenResponse>(opened).await)
            }
        };

        // Past the custody TTL the login session still prepares and opens;
        // the custody session it opens stays within the custody TTL.
        now.store(start + 1200, Ordering::Release);
        let opened = prepare_and_open(verified.token.clone()).await.unwrap();
        assert!(opened.expires_at <= start + 1200 + custody_ttl);

        // The custody session expires on its own clock while the login
        // session is still valid and can open a new one.
        now.store(opened.expires_at - 1, Ordering::Release);
        let read = app
            .clone()
            .oneshot(stream_request(
                &format!("/object/{CUSTODY_MINT}/0"),
                &opened.token,
                peer(1),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(read.status(), StatusCode::OK);
        now.store(opened.expires_at, Ordering::Release);
        let expired_read = app
            .clone()
            .oneshot(stream_request(
                &format!("/object/{CUSTODY_MINT}/0"),
                &opened.token,
                peer(1),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(expired_read.status(), StatusCode::UNAUTHORIZED);
        assert!(prepare_and_open(verified.token.clone()).await.is_ok());

        // The login session works up to its last second and not at expiry.
        now.store(start + login_ttl - 1, Ordering::Release);
        assert!(prepare_and_open(verified.token.clone()).await.is_ok());
        now.store(start + login_ttl, Ordering::Release);
        assert_eq!(
            prepare_and_open(verified.token).await.err(),
            Some(StatusCode::UNAUTHORIZED)
        );
    }

    #[tokio::test]
    async fn refused_open_leaves_the_buyers_prepare_intact() {
        let now = Arc::new(AtomicU64::new(1_800_000_000));
        let (app, state) = app_and_state(enabled_config(), MockBackend::new(true), now);
        let (key, wallet) = wallet_key(43);
        let (_, other_wallet) = wallet_key(44);
        let session = state.issue_token(&wallet, None).unwrap();
        let other_session = state.issue_token(&other_wallet, None).unwrap();
        let prepared = app
            .clone()
            .oneshot(authed_json_request(
                "/custody/prepare",
                &session,
                json!({ "wallet": wallet, "mint_id": CUSTODY_MINT }),
                ORIGIN_VALUE,
                peer(1),
            ))
            .await
            .unwrap();
        let prepared: CustodyPrepareResponse = response_json(prepared).await;
        let open_body = json!({
            "prepare_id": prepared.prepare_id,
            "signature": sign(&key, &prepared.signing_message),
        });
        let refused = app
            .clone()
            .oneshot(authed_json_request(
                "/custody/open",
                &other_session,
                open_body.clone(),
                ORIGIN_VALUE,
                peer(2),
            ))
            .await
            .unwrap();
        assert_eq!(refused.status(), StatusCode::FORBIDDEN);
        let opened = app
            .oneshot(authed_json_request(
                "/custody/open",
                &session,
                open_body,
                ORIGIN_VALUE,
                peer(1),
            ))
            .await
            .unwrap();
        assert_eq!(opened.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn custody_open_respects_playback_limits_and_close_has_its_own_allowance() {
        let now = Arc::new(AtomicU64::new(1_800_000_000));
        let mut config = enabled_config();
        config.per_wallet_max_concurrent_streams = 1;
        let (app, state) = app_and_state(config, MockBackend::new(true), Arc::clone(&now));
        let (key, wallet) = wallet_key(45);
        let session = state.issue_token(&wallet, None).unwrap();
        let prepare = || {
            let app = app.clone();
            let session = session.clone();
            let wallet = wallet.clone();
            async move {
                let response = app
                    .oneshot(authed_json_request(
                        "/custody/prepare",
                        &session,
                        json!({ "wallet": wallet, "mint_id": CUSTODY_MINT }),
                        ORIGIN_VALUE,
                        peer(1),
                    ))
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::OK);
                response_json::<CustodyPrepareResponse>(response).await
            }
        };
        let open = |prepared: CustodyPrepareResponse| {
            authed_json_request(
                "/custody/open",
                &session,
                json!({
                    "prepare_id": prepared.prepare_id,
                    "signature": sign(&key, &prepared.signing_message),
                }),
                ORIGIN_VALUE,
                peer(1),
            )
        };
        let close = |token: &str| {
            Request::builder()
                .method(Method::POST)
                .uri("/custody/close")
                .header(ORIGIN, ORIGIN_VALUE)
                .header(AUTHORIZATION, format!("Bearer {token}"))
                .extension(ConnectInfo(peer(1)))
                .body(Body::empty())
                .unwrap()
        };
        let first = app.clone().oneshot(open(prepare().await)).await.unwrap();
        assert_eq!(first.status(), StatusCode::OK);
        let first: CustodyOpenResponse = response_json(first).await;
        let second = prepare().await;

        // While the wallet's one stream is busy, open is refused; close is not.
        let held = app
            .clone()
            .oneshot(stream_request(
                &format!("/media/{MINT}"),
                &direct_token(&state, &wallet, MINT),
                peer(1),
                Some("bytes=0-0"),
            ))
            .await
            .unwrap();
        assert_eq!(held.status(), StatusCode::PARTIAL_CONTENT);
        let busy_open = app.clone().oneshot(open(second)).await.unwrap();
        assert_eq!(busy_open.status(), StatusCode::TOO_MANY_REQUESTS);
        let busy_close = app.clone().oneshot(close(&first.token)).await.unwrap();
        assert_eq!(busy_close.status(), StatusCode::NO_CONTENT);
        drop(held);

        // The wallet rate applies to open.
        now.store(1_800_000_000 + 120, Ordering::Release);
        let mut rated = enabled_config();
        rated.per_wallet_requests_per_min = 1;
        let (app, state) = app_and_state(rated, MockBackend::new(true), now);
        let token = state.issue_token(&wallet, None).unwrap();
        let prepared = app
            .clone()
            .oneshot(authed_json_request(
                "/custody/prepare",
                &token,
                json!({ "wallet": wallet, "mint_id": CUSTODY_MINT }),
                ORIGIN_VALUE,
                peer(1),
            ))
            .await
            .unwrap();
        let prepared: CustodyPrepareResponse = response_json(prepared).await;
        let rated_open = app
            .clone()
            .oneshot(authed_json_request(
                "/custody/open",
                &token,
                json!({
                    "prepare_id": prepared.prepare_id,
                    "signature": sign(&key, &prepared.signing_message),
                }),
                ORIGIN_VALUE,
                peer(1),
            ))
            .await
            .unwrap();
        assert_eq!(rated_open.status(), StatusCode::TOO_MANY_REQUESTS);

        // Budget of two: prepare and open spend the playback budget, and close
        // still succeeds from its own allowance, which is itself bounded.
        let mut rated = enabled_config();
        rated.per_wallet_requests_per_min = 2;
        let now = Arc::new(AtomicU64::new(1_800_000_000 + 240));
        let (app, state) = app_and_state(rated, MockBackend::new(true), now);
        let token = state.issue_token(&wallet, None).unwrap();
        let prepared = app
            .clone()
            .oneshot(authed_json_request(
                "/custody/prepare",
                &token,
                json!({ "wallet": wallet, "mint_id": CUSTODY_MINT }),
                ORIGIN_VALUE,
                peer(1),
            ))
            .await
            .unwrap();
        let prepared: CustodyPrepareResponse = response_json(prepared).await;
        let opened = app
            .clone()
            .oneshot(authed_json_request(
                "/custody/open",
                &token,
                json!({
                    "prepare_id": prepared.prepare_id,
                    "signature": sign(&key, &prepared.signing_message),
                }),
                ORIGIN_VALUE,
                peer(1),
            ))
            .await
            .unwrap();
        assert_eq!(opened.status(), StatusCode::OK);
        let opened: CustodyOpenResponse = response_json(opened).await;
        let mut closes = Vec::new();
        for _ in 0..3 {
            closes.push(
                app.clone()
                    .oneshot(close(&opened.token))
                    .await
                    .unwrap()
                    .status(),
            );
        }
        assert_eq!(
            closes,
            [
                StatusCode::NO_CONTENT,
                StatusCode::UNAUTHORIZED,
                StatusCode::TOO_MANY_REQUESTS
            ]
        );
        // Without a bearer, close is refused.
        let unauthenticated = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/custody/close")
                    .header(ORIGIN, ORIGIN_VALUE)
                    .extension(ConnectInfo(peer(2)))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn close_allowance_per_ip_is_bounded_and_separate_from_playback() {
        let now = Arc::new(AtomicU64::new(1_800_000_000));
        let mut config = enabled_config();
        config.per_ip_requests_per_min = 2;
        let (app, state) = app_and_state(config, MockBackend::new(true), now);
        let (_, wallet) = wallet_key(46);
        // Spend the IP's playback budget.
        let token = direct_token(&state, &wallet, MINT);
        for _ in 0..2 {
            let _ = app
                .clone()
                .oneshot(stream_request(
                    &format!("/object/{MINT}/0"),
                    &token,
                    peer(7),
                    None,
                ))
                .await
                .unwrap();
        }
        let spent = app
            .clone()
            .oneshot(stream_request(
                &format!("/object/{MINT}/0"),
                &token,
                peer(7),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(spent.status(), StatusCode::TOO_MANY_REQUESTS);
        // Close from that IP still reaches authentication, twice, then its own
        // bound refuses it.
        let mut closes = Vec::new();
        for _ in 0..3 {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/custody/close")
                        .header(ORIGIN, ORIGIN_VALUE)
                        .header(AUTHORIZATION, "Bearer not-a-token")
                        .extension(ConnectInfo(peer(7)))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            closes.push(response.status());
        }
        assert_eq!(
            closes,
            [
                StatusCode::UNAUTHORIZED,
                StatusCode::UNAUTHORIZED,
                StatusCode::TOO_MANY_REQUESTS
            ]
        );
    }

    #[tokio::test]
    async fn bearer_tamper_and_expiry_are_rejected_deterministically() {
        let now = Arc::new(AtomicU64::new(1_800_000_000));
        let backend = MockBackend::new(true);
        let (app, state) = app_and_state(enabled_config(), backend, Arc::clone(&now));
        let (_, wallet) = wallet_key(8);
        let token = direct_token(&state, &wallet, MINT);
        let mut tampered = token.clone().into_bytes();
        let last = tampered.last_mut().unwrap();
        *last = if *last == b'A' { b'B' } else { b'A' };
        let tampered = String::from_utf8(tampered).unwrap();
        let denied = app
            .clone()
            .oneshot(stream_request(
                &format!("/media/{MINT}"),
                &tampered,
                peer(1),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);

        now.fetch_add(MAX_LOGIN_SESSION_TTL_SECS + 1, Ordering::AcqRel);
        let expired = app
            .oneshot(stream_request(
                &format!("/media/{MINT}"),
                &token,
                peer(1),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(expired.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn wallet_wide_and_mint_scoped_tokens_enforce_ownership_scope() {
        const OTHER_MINT: &str = "base:8453:0xabc:8";

        let now = Arc::new(AtomicU64::new(1_800_000_000));
        let backend = MockBackend::new(false);
        let (app, state) = app_and_state(enabled_config(), backend.clone(), now);
        let (_, wallet) = wallet_key(18);

        let wallet_token = state.issue_token(&wallet, None).unwrap();
        let non_owner = app
            .clone()
            .oneshot(stream_request(
                &format!("/media/{MINT}"),
                &wallet_token,
                peer(1),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(non_owner.status(), StatusCode::FORBIDDEN);
        assert_eq!(backend.ownership_checks.load(Ordering::Acquire), 1);

        let scoped_token = direct_token(&state, &wallet, MINT);
        let wrong_mint = app
            .oneshot(stream_request(
                &format!("/media/{OTHER_MINT}"),
                &scoped_token,
                peer(2),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(wrong_mint.status(), StatusCode::FORBIDDEN);
        assert_eq!(backend.ownership_checks.load(Ordering::Acquire), 1);
        assert_eq!(backend.fetches.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn media_ranges_and_reader_chunks_have_safe_headers() {
        let now = Arc::new(AtomicU64::new(1_800_000_000));
        let backend = MockBackend::new(true);
        let (app, state) = app_and_state(enabled_config(), backend, now);
        let (_, wallet) = wallet_key(9);
        let token = direct_token(&state, &wallet, MINT);

        let full = app
            .clone()
            .oneshot(stream_request(
                &format!("/media/{MINT}"),
                &token,
                peer(1),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(full.status(), StatusCode::OK);
        assert_eq!(full.headers()[CONTENT_TYPE], "video/mp4");
        assert_eq!(full.headers()[CACHE_CONTROL], "no-store");
        assert_eq!(full.headers()["x-content-type-options"], "nosniff");
        assert_eq!(to_bytes(full.into_body(), 64).await.unwrap(), "abcdefgh");

        let partial = app
            .clone()
            .oneshot(stream_request(
                &format!("/media/{MINT}"),
                &token,
                peer(2),
                Some("bytes=2-4"),
            ))
            .await
            .unwrap();
        assert_eq!(partial.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(partial.headers()[CONTENT_RANGE], "bytes 2-4/8");
        assert_eq!(to_bytes(partial.into_body(), 64).await.unwrap(), "cde");

        let unsatisfied = app
            .clone()
            .oneshot(stream_request(
                &format!("/media/{MINT}"),
                &token,
                peer(2),
                Some("bytes=80-90"),
            ))
            .await
            .unwrap();
        assert_eq!(unsatisfied.status(), StatusCode::RANGE_NOT_SATISFIABLE);
        assert_eq!(unsatisfied.headers()[CONTENT_RANGE], "bytes */8");

        let object = app
            .oneshot(stream_request(
                &format!("/object/{MINT}/3"),
                &token,
                peer(3),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(object.status(), StatusCode::OK);
        assert_eq!(object.headers()[CONTENT_TYPE], "application/octet-stream");
        assert_eq!(object.headers()[CACHE_CONTROL], "no-store");
        assert!(!object.headers().contains_key(ACCEPT_RANGES));
        assert_eq!(to_bytes(object.into_body(), 64).await.unwrap(), "chunk-3");
    }

    async fn assert_second_stream_denied(
        config: PublicWebViewerConfig,
        first_wallet: &str,
        second_wallet: &str,
        first_peer: SocketAddr,
        second_peer: SocketAddr,
    ) {
        let now = Arc::new(AtomicU64::new(1_800_000_000));
        let (app, state) = app_and_state(config, MockBackend::new(true), now);
        let first_token = direct_token(&state, first_wallet, MINT);
        let second_token = direct_token(&state, second_wallet, MINT);
        let first = app
            .clone()
            .oneshot(stream_request(
                &format!("/media/{MINT}"),
                &first_token,
                first_peer,
                Some("bytes=0-0"),
            ))
            .await
            .unwrap();
        assert_eq!(first.status(), StatusCode::PARTIAL_CONTENT);
        let denied = app
            .clone()
            .oneshot(stream_request(
                &format!("/media/{MINT}"),
                &second_token,
                second_peer,
                Some("bytes=0-0"),
            ))
            .await
            .unwrap();
        assert_eq!(denied.status(), StatusCode::TOO_MANY_REQUESTS);
        drop(first);
        let released = app
            .oneshot(stream_request(
                &format!("/media/{MINT}"),
                &second_token,
                second_peer,
                Some("bytes=0-0"),
            ))
            .await
            .unwrap();
        assert_eq!(released.status(), StatusCode::PARTIAL_CONTENT);
    }

    #[tokio::test]
    async fn global_per_ip_and_per_wallet_stream_caps_release_with_bodies() {
        let (_, wallet_a) = wallet_key(10);
        let (_, wallet_b) = wallet_key(11);

        let mut global = enabled_config();
        global.global_max_concurrent_streams = 1;
        global.per_ip_max_concurrent_streams = 10;
        global.per_wallet_max_concurrent_streams = 10;
        assert_second_stream_denied(global, &wallet_a, &wallet_b, peer(1), peer(2)).await;

        let mut per_ip = enabled_config();
        per_ip.global_max_concurrent_streams = 10;
        per_ip.per_ip_max_concurrent_streams = 1;
        per_ip.per_wallet_max_concurrent_streams = 10;
        assert_second_stream_denied(per_ip, &wallet_a, &wallet_b, peer(1), peer(1)).await;

        let mut per_wallet = enabled_config();
        per_wallet.global_max_concurrent_streams = 10;
        per_wallet.per_ip_max_concurrent_streams = 10;
        per_wallet.per_wallet_max_concurrent_streams = 1;
        assert_second_stream_denied(per_wallet, &wallet_a, &wallet_a, peer(1), peer(2)).await;
    }

    #[tokio::test]
    async fn staging_budget_releases_on_body_drop_and_backend_error() {
        let mut config = enabled_config();
        config.max_temp_staging_bytes = 8;
        let now = Arc::new(AtomicU64::new(1_800_000_000));
        let backend = MockBackend::new(true);
        let (app, state) = app_and_state(config, backend.clone(), now);
        let (_, wallet_a) = wallet_key(12);
        let (_, wallet_b) = wallet_key(13);
        let token_a = direct_token(&state, &wallet_a, MINT);
        let token_b = direct_token(&state, &wallet_b, MINT);

        let held = app
            .clone()
            .oneshot(stream_request(
                &format!("/media/{MINT}"),
                &token_a,
                peer(1),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(state.staged_bytes.load(Ordering::Acquire), 8);
        let denied = app
            .clone()
            .oneshot(stream_request(
                &format!("/media/{MINT}"),
                &token_b,
                peer(2),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(denied.status(), StatusCode::TOO_MANY_REQUESTS);
        drop(held);
        assert_eq!(state.staged_bytes.load(Ordering::Acquire), 0);

        backend.fail_fetch.store(true, Ordering::Release);
        let failed = app
            .clone()
            .oneshot(stream_request(
                &format!("/media/{MINT}"),
                &token_b,
                peer(2),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(failed.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(state.staged_bytes.load(Ordering::Acquire), 0);
        backend.fail_fetch.store(false, Ordering::Release);
        let recovered = app
            .oneshot(stream_request(
                &format!("/media/{MINT}"),
                &token_b,
                peer(2),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(recovered.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn concurrent_streams_share_staging_pool_larger_than_one_chunk() {
        let mut config = enabled_config();
        config.max_temp_staging_bytes = 8 * 1024 * 1024;
        let now = Arc::new(AtomicU64::new(1_800_000_000));
        let (app, state) = app_and_state(config, MockBackend::new(true), now);
        let (_, wallet_a) = wallet_key(19);
        let (_, wallet_b) = wallet_key(20);
        let token_a = direct_token(&state, &wallet_a, MINT);
        let token_b = direct_token(&state, &wallet_b, MINT);

        let first = app
            .clone()
            .oneshot(stream_request(
                &format!("/media/{MINT}"),
                &token_a,
                peer(1),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(first.status(), StatusCode::OK);
        let second = app
            .oneshot(stream_request(
                &format!("/media/{MINT}"),
                &token_b,
                peer(2),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(second.status(), StatusCode::OK);
        assert_eq!(state.staged_bytes.load(Ordering::Acquire), 16);
        drop(first);
        assert_eq!(state.staged_bytes.load(Ordering::Acquire), 8);
        drop(second);
        assert_eq!(state.staged_bytes.load(Ordering::Acquire), 0);
    }

    fn forwarded_challenge(wallet: &str, address: SocketAddr, forwarded: &str) -> Request<Body> {
        let mut request = json_request(
            "/siwe/challenge",
            json!({ "wallet": wallet }),
            ORIGIN_VALUE,
            address,
        );
        request
            .headers_mut()
            .insert("x-forwarded-for", HeaderValue::from_str(forwarded).unwrap());
        request
    }

    #[tokio::test]
    async fn rates_use_direct_peer_until_trusted_proxy_mode_is_enabled() {
        let (_, wallet_a) = wallet_key(14);
        let (_, wallet_b) = wallet_key(15);

        let mut direct = enabled_config();
        direct.per_ip_requests_per_min = 1;
        direct.per_wallet_requests_per_min = 10;
        let app = router(direct, MockBackend::new(true)).unwrap();
        for (wallet, address) in [(&wallet_a, peer(1)), (&wallet_b, peer(2))] {
            let response = app
                .clone()
                .oneshot(forwarded_challenge(wallet, address, "198.51.100.7"))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
        }

        let mut trusted = enabled_config();
        trusted.trust_forwarded_for = true;
        trusted.per_ip_requests_per_min = 1;
        trusted.per_wallet_requests_per_min = 10;
        let app = router(trusted, MockBackend::new(true)).unwrap();
        let first = app
            .clone()
            .oneshot(forwarded_challenge(&wallet_a, peer(1), "198.51.100.7"))
            .await
            .unwrap();
        assert_eq!(first.status(), StatusCode::OK);
        let denied = app
            .oneshot(forwarded_challenge(&wallet_b, peer(2), "198.51.100.7"))
            .await
            .unwrap();
        assert_eq!(denied.status(), StatusCode::TOO_MANY_REQUESTS);

        // Multi-hop chains use the rightmost proxy-appended address so a
        // client-supplied leftmost hop cannot split the rate-limit bucket.
        let mut trusted_chain = enabled_config();
        trusted_chain.trust_forwarded_for = true;
        trusted_chain.per_ip_requests_per_min = 1;
        trusted_chain.per_wallet_requests_per_min = 10;
        let app = router(trusted_chain, MockBackend::new(true)).unwrap();
        let first_hop = app
            .clone()
            .oneshot(forwarded_challenge(
                &wallet_a,
                peer(1),
                "203.0.113.9, 198.51.100.7",
            ))
            .await
            .unwrap();
        assert_eq!(first_hop.status(), StatusCode::OK);
        let spoofed_hop = app
            .oneshot(forwarded_challenge(
                &wallet_b,
                peer(2),
                "203.0.113.8, 198.51.100.7",
            ))
            .await
            .unwrap();
        assert_eq!(spoofed_hop.status(), StatusCode::TOO_MANY_REQUESTS);

        // Challenges charge no wallet budget; authenticated calls do, across IPs.
        let mut per_wallet = enabled_config();
        per_wallet.per_ip_requests_per_min = 10;
        per_wallet.per_wallet_requests_per_min = 1;
        let now = Arc::new(AtomicU64::new(1_800_000_000));
        let (app, state) = app_and_state(per_wallet, MockBackend::new(true), now);
        for address in [peer(1), peer(2)] {
            let challenge = app
                .clone()
                .oneshot(json_request(
                    "/siwe/challenge",
                    json!({ "wallet": wallet_a }),
                    ORIGIN_VALUE,
                    address,
                ))
                .await
                .unwrap();
            assert_eq!(challenge.status(), StatusCode::OK);
        }
        let session = state.issue_token(&wallet_a, None).unwrap();
        let mut statuses = Vec::new();
        for address in [peer(3), peer(4)] {
            let prepared = app
                .clone()
                .oneshot(authed_json_request(
                    "/custody/prepare",
                    &session,
                    json!({ "wallet": wallet_a, "mint_id": CUSTODY_MINT }),
                    ORIGIN_VALUE,
                    address,
                ))
                .await
                .unwrap();
            statuses.push(prepared.status());
        }
        assert_eq!(statuses, [StatusCode::OK, StatusCode::TOO_MANY_REQUESTS]);

        let mut stream_rate = enabled_config();
        stream_rate.per_ip_requests_per_min = 1;
        stream_rate.per_wallet_requests_per_min = 10;
        let now = Arc::new(AtomicU64::new(1_800_000_000));
        let (app, state) = app_and_state(stream_rate, MockBackend::new(true), now);
        let token = direct_token(&state, &wallet_b, MINT);
        let first = app
            .clone()
            .oneshot(stream_request(
                &format!("/media/{MINT}"),
                &token,
                peer(9),
                Some("bytes=0-0"),
            ))
            .await
            .unwrap();
        assert_eq!(first.status(), StatusCode::PARTIAL_CONTENT);
        drop(first);
        let denied = app
            .oneshot(stream_request(
                &format!("/object/{MINT}/0"),
                &token,
                peer(9),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(denied.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn invalid_media_tokens_and_health_requests_consume_ip_rate_budget() {
        let mut media_config = enabled_config();
        media_config.per_ip_requests_per_min = 2;
        media_config.per_wallet_requests_per_min = 10;
        let media_app = router(media_config, MockBackend::new(true)).unwrap();
        for _ in 0..2 {
            let denied = media_app
                .clone()
                .oneshot(stream_request(
                    &format!("/media/{MINT}"),
                    "invalid-token",
                    peer(1),
                    None,
                ))
                .await
                .unwrap();
            assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
        }
        let rate_limited = media_app
            .oneshot(stream_request(
                &format!("/media/{MINT}"),
                "invalid-token",
                peer(1),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(rate_limited.status(), StatusCode::TOO_MANY_REQUESTS);

        let mut health_config = enabled_config();
        health_config.per_ip_requests_per_min = 2;
        let health_app = router(health_config, MockBackend::new(true)).unwrap();
        for _ in 0..2 {
            let healthy = health_app
                .clone()
                .oneshot(health_request(peer(2)))
                .await
                .unwrap();
            assert_eq!(healthy.status(), StatusCode::OK);
        }
        let rate_limited = health_app.oneshot(health_request(peer(2))).await.unwrap();
        assert_eq!(rate_limited.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn full_challenge_store_refuses_newcomers_and_keeps_live_challenges() {
        let mut config = enabled_config();
        config.max_pending_nonces = 2;
        let app = router(config, MockBackend::new(true)).unwrap();
        let (key_a, wallet_a) = wallet_key(16);
        let (key_b, wallet_b) = wallet_key(17);
        let (_, wallet_c) = wallet_key(18);
        let first = challenge_for(&app, &wallet_a, Some(MINT), peer(1)).await;
        let second = challenge_for(&app, &wallet_b, Some(MINT), peer(2)).await;
        let refused = app
            .clone()
            .oneshot(json_request(
                "/siwe/challenge",
                json!({ "wallet": wallet_c }),
                ORIGIN_VALUE,
                peer(1),
            ))
            .await
            .unwrap();
        assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
        for (key, challenge, address) in [(&key_a, &first, peer(1)), (&key_b, &second, peer(2))] {
            let verified = verify_for(&app, key, challenge, Some(MINT), address).await;
            assert_eq!(verified.status(), StatusCode::OK);
        }
    }

    #[tokio::test]
    async fn per_ip_challenge_cap_refuses_only_that_caller() {
        let mut config = enabled_config();
        config.per_ip_max_pending_nonces = 1;
        let app = router(config, MockBackend::new(true)).unwrap();
        let (key, wallet) = wallet_key(19);
        let (_, other) = wallet_key(20);
        let first = challenge_for(&app, &wallet, None, peer(1)).await;
        let second = app
            .clone()
            .oneshot(json_request(
                "/siwe/challenge",
                json!({ "wallet": other }),
                ORIGIN_VALUE,
                peer(1),
            ))
            .await
            .unwrap();
        assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
        challenge_for(&app, &other, None, peer(2)).await;
        let verified = verify_for(&app, &key, &first, None, peer(1)).await;
        assert_eq!(verified.status(), StatusCode::OK);
        // A consumed challenge frees the caller's slot.
        challenge_for(&app, &other, None, peer(1)).await;
    }

    #[tokio::test]
    async fn login_traffic_does_not_spend_a_wallets_playback_budget() {
        let now = Arc::new(AtomicU64::new(1_800_000_000));
        let mut config = enabled_config();
        config.per_wallet_requests_per_min = 2;
        let (app, state) = app_and_state(config, MockBackend::new(true), now);
        let (_, victim) = wallet_key(21);
        let (attacker_key, _) = wallet_key(22);
        for _ in 0..4 {
            let challenge = challenge_for(&app, &victim, None, peer(9)).await;
            let failed = verify_for(&app, &attacker_key, &challenge, None, peer(9)).await;
            assert_eq!(failed.status(), StatusCode::UNAUTHORIZED);
        }
        let session = state.issue_token(&victim, None).unwrap();
        for _ in 0..2 {
            let prepared = app
                .clone()
                .oneshot(authed_json_request(
                    "/custody/prepare",
                    &session,
                    json!({ "wallet": victim, "mint_id": CUSTODY_MINT }),
                    ORIGIN_VALUE,
                    peer(1),
                ))
                .await
                .unwrap();
            assert_eq!(prepared.status(), StatusCode::OK);
        }
    }

    #[test]
    fn rfc3339_round_trip_covers_epoch_and_leap_day() {
        for timestamp in [0, 1_582_934_400, 1_800_000_000, 253_402_300_799] {
            let encoded = format_rfc3339(timestamp);
            assert_eq!(parse_rfc3339(&encoded).unwrap(), timestamp);
        }
    }

    #[tokio::test]
    async fn throttled_responses_expose_retry_after_and_revoked_reads_spend_ip_budget() {
        let now = Arc::new(AtomicU64::new(1_800_000_042)); // 18s until next minute
        let mut config = enabled_config();
        config.per_ip_requests_per_min = 3;
        config.per_wallet_requests_per_min = 10;
        let (app, state) = app_and_state(config, MockBackend::new(true), Arc::clone(&now));
        let (_, wallet) = wallet_key(25);
        let session = state.issue_token(&wallet, None).unwrap();

        let prepare = || {
            app.clone().oneshot(authed_json_request(
                "/custody/prepare",
                &session,
                json!({ "wallet": wallet, "mint_id": CUSTODY_MINT }),
                ORIGIN_VALUE,
                peer(1),
            ))
        };
        for _ in 0..3 {
            assert_eq!(prepare().await.unwrap().status(), StatusCode::OK);
        }
        let throttled = prepare().await.unwrap();
        assert_eq!(throttled.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(throttled.headers()["retry-after"], "18");
        assert_eq!(
            throttled.headers()["access-control-expose-headers"],
            "Retry-After"
        );

        let capacity = PublicWebViewerError::Capacity.response();
        assert_eq!(capacity.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(capacity.headers()["retry-after"], "1");

        // Closed/revoked custody tokens still spend IP rate budget and hit 429.
        now.store(1_800_000_060, Ordering::Release);
        let custody_token = state
            .issue_custody_token(&CustodyOpenResult {
                wallet: wallet.clone(),
                mint_id: CUSTODY_MINT.to_string(),
                viewer_handle: "00".repeat(32),
                expires_at: 1_800_001_000,
                content_kind: "object".to_string(),
                part_count: 1,
                content: ViewerContentDescription {
                    mime_type: "application/pdf".to_string(),
                    codecs: None,
                    total_bytes: Some(12),
                    renditions: Vec::new(),
                },
            })
            .unwrap();
        for _ in 0..3 {
            let denied = app
                .clone()
                .oneshot(stream_request(
                    &format!("/object/{CUSTODY_MINT}/0"),
                    &custody_token,
                    peer(4),
                    None,
                ))
                .await
                .unwrap();
            assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
        }
        let limited = app
            .oneshot(stream_request(
                &format!("/object/{CUSTODY_MINT}/0"),
                &custody_token,
                peer(4),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(limited.headers()["retry-after"], "60");
    }

    /// Exercise the public `/public/viewer/...` wire contract against the
    /// supplied Runtime and compare every returned part with clear bytes.
    #[cfg(unix)]
    pub(in crate::api) async fn read_public_viewer_visit(
        app: Router,
        asset: &ViewerChainAsset,
        expected: &[(CustodyPartRequest, Vec<u8>)],
    ) {
        let (key, wallet) = wallet_key(29);
        let address = peer(1);
        let send = |mut req: Request<Body>| {
            *req.uri_mut() = format!("/public/viewer{}", req.uri()).parse().unwrap();
            req.headers_mut()
                .insert("host", HeaderValue::from_static("localhost:61180"));
            app.clone().oneshot(req)
        };
        let challenge = send(json_request(
            "/siwe/challenge",
            json!({ "wallet": wallet }),
            ORIGIN_VALUE,
            address,
        ))
        .await
        .unwrap();
        assert_eq!(challenge.status(), StatusCode::OK);
        let challenge: ChallengeResponse = response_json(challenge).await;
        let verified = send(json_request(
            "/siwe/verify",
            json!({
                "message": challenge.message,
                "signature": sign(&key, &challenge.message),
            }),
            ORIGIN_VALUE,
            address,
        ))
        .await
        .unwrap();
        assert_eq!(verified.status(), StatusCode::OK);
        let session: VerifyResponse = response_json(verified).await;
        let post = |path: &str, body| {
            send(authed_json_request(
                path,
                &session.token,
                body,
                ORIGIN_VALUE,
                address,
            ))
        };
        let token = u64::from_str_radix(asset.token_id.trim_start_matches("0x"), 16).unwrap();
        let response = post(
            "/custody/prepare",
            json!({
                "wallet": wallet,
                "ledger": asset.ledger,
                "token_id": token.to_string(),
            }),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "public viewer prepare");
        let prepared: CustodyPrepareResponse = response_json(response).await;
        let response = post(
            "/custody/open",
            json!({
                "prepare_id": prepared.prepare_id,
                "signature": sign(&key, &prepared.signing_message),
            }),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "public viewer open");
        let opened: CustodyOpenResponse = response_json(response).await;
        let id = &opened.mint_id;
        assert_eq!(*id, prepared.mint_id);
        assert_eq!(opened.part_count as usize, expected.len());
        for (part, clear) in expected {
            let path = match part {
                CustodyPartRequest::ObjectChunk { chunk_index } => {
                    format!("/object/{id}/{chunk_index}")
                }
                CustodyPartRequest::MediaInit {
                    rendition: Some(track),
                } => format!("/media/{id}?part=init&rendition={track}"),
                CustodyPartRequest::MediaSegment {
                    rendition: Some(track),
                    index,
                } => format!("/media/{id}?part={index}&rendition={track}"),
                _ => panic!("fixture uses split audio and video tracks"),
            };
            let response = send(stream_request(&path, &opened.token, address, None))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{path}");
            let bytes = to_bytes(response.into_body(), clear.len()).await.unwrap();
            assert_eq!(bytes.as_ref(), clear.as_slice(), "{part:?}");
        }
        let close = send(
            Request::builder()
                .method(Method::POST)
                .uri("/custody/close")
                .header(ORIGIN, ORIGIN_VALUE)
                .header(AUTHORIZATION, format!("Bearer {}", opened.token))
                .extension(ConnectInfo(address))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(close.status(), StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn rc5_public_web_viewer_siwe_stream_expiry_and_origin_guards() {
        let now = Arc::new(AtomicU64::new(1_800_000_000));
        let (app, state) =
            app_and_state(enabled_config(), MockBackend::new(true), Arc::clone(&now));
        let (key, wallet) = wallet_key(31);
        let address = peer(10);

        // Cross-origin requests fail closed before issuing a challenge.
        let cross_origin = app
            .clone()
            .oneshot(json_request(
                "/siwe/challenge",
                json!({ "wallet": wallet }),
                "https://untrusted.example",
                address,
            ))
            .await
            .unwrap();
        assert_eq!(cross_origin.status(), StatusCode::FORBIDDEN);

        // Wallet-only SIWE login + prepare + open + authorized read succeeds.
        let challenge = challenge_for(&app, &wallet, None, address).await;
        let verified = verify_for(&app, &key, &challenge, None, address).await;
        assert_eq!(verified.status(), StatusCode::OK);
        let session: VerifyResponse = response_json(verified).await;
        let prepared = app
            .clone()
            .oneshot(authed_json_request(
                "/custody/prepare",
                &session.token,
                json!({ "wallet": wallet, "mint_id": CUSTODY_MINT }),
                ORIGIN_VALUE,
                address,
            ))
            .await
            .unwrap();
        assert_eq!(prepared.status(), StatusCode::OK);
        let prepared: CustodyPrepareResponse = response_json(prepared).await;
        let opened = app
            .clone()
            .oneshot(authed_json_request(
                "/custody/open",
                &session.token,
                json!({
                    "prepare_id": prepared.prepare_id,
                    "signature": sign(&key, &prepared.signing_message),
                }),
                ORIGIN_VALUE,
                address,
            ))
            .await
            .unwrap();
        assert_eq!(opened.status(), StatusCode::OK);
        let opened: CustodyOpenResponse = response_json(opened).await;

        let allowed = app
            .clone()
            .oneshot(stream_request(
                &format!("/object/{CUSTODY_MINT}/0"),
                &opened.token,
                address,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(allowed.status(), StatusCode::OK);

        // Once the bounded viewing session expires, further reads fail closed.
        now.store(opened.expires_at.saturating_add(1), Ordering::Release);
        let expired = app
            .clone()
            .oneshot(stream_request(
                &format!("/object/{CUSTODY_MINT}/0"),
                &opened.token,
                address,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(expired.status(), StatusCode::UNAUTHORIZED);

        // Missing auth fails closed even on a fresh session window.
        let unauth = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/object/{CUSTODY_MINT}/0"))
                    .header(ORIGIN, ORIGIN_VALUE)
                    .extension(ConnectInfo(address))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
        let _ = state;
    }
}
