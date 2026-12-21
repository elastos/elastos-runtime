use super::*;
use crate::api::gateway_public_web_viewer::PublicWebViewerError;
use crate::api::gateway_public_web_viewer_item::{resolve_local_mint, ViewerChainAsset};
use std::collections::{HashMap, VecDeque};
use std::sync::{LazyLock, Mutex};

/// Whether `buyer_account` holds access to `item` itself -- asked by the item
/// (`AuthorityGateway.hasAccess(accessor, ledger, tokenId)`, R50), so it
/// needs no KID -- corroborated exactly like the KID-keyed read and at the
/// same block (`latest`, pinned and agreed across sources).
///
/// `Ok(None)` only for a real "no access". A chain that could not answer is
/// `RuntimeCustodyAccessUnanswered`, as for the KID-keyed read.
pub(in crate::api::gateway) async fn resolve_runtime_market_item_access(
    state: &GatewayState,
    item: &crate::protected_content_market::RuntimeMarketItem,
    buyer_account: &RuntimeCustodyCreatorAccount,
    request_id: &str,
) -> anyhow::Result<Option<ResolvedProtectedContentPurchaseAccess>> {
    item_access_at_head(
        state,
        &item.chain_namespace,
        &item.network,
        &buyer_account.address,
        (&item.ledger, &item.token_id),
        request_id,
    )
    .await
}

async fn item_access_at_head(
    state: &GatewayState,
    namespace: &str,
    network: &str,
    wallet: &str,
    (ledger, token_id): (&str, &str),
    request_id: &str,
) -> anyhow::Result<Option<ResolvedProtectedContentPurchaseAccess>> {
    let response = wallet_chain_provider_data(
        state,
        serde_json::json!({
            "op": "resolve_protected_content_item_access",
            "request_id": request_id,
            "network": network,
            "wallet": wallet,
            "ledger": ledger,
            "token_id": token_id,
            "block": "latest",
        }),
    )
    .await
    .map_err(|(status, message)| {
        anyhow::Error::new(RuntimeCustodyAccessUnanswered { status, message })
    })?;
    let access: ResolvedProtectedContentPurchaseAccess =
        serde_json::from_value(response).map_err(purchase_unavailable!())?;
    if access.schema != "elastos.chain.protected-content-item-access/v1"
        || access.request_id != request_id
        || access.network != network
        || access.chain_id != runtime_custody_purchase_chain_id(namespace)?
        || !access.wallet.eq_ignore_ascii_case(wallet)
        || access.content_access_id.is_some()
        || !access
            .ledger
            .as_deref()
            .is_some_and(|value| value.eq_ignore_ascii_case(ledger))
        || !access
            .token_id
            .as_deref()
            .is_some_and(|value| value.eq_ignore_ascii_case(token_id))
    {
        return Err(purchase_unavailable_missing!()());
    }
    Ok(access.has_access.then_some(access))
}

#[derive(Debug)]
pub(in crate::api::gateway) enum UnlistedItemError {
    NoAccess,
    AccessUnavailable,
    NotFound,
    PoolUnresolved,
    RateLimited,
    Backend(anyhow::Error),
}

#[derive(Clone, Copy)]
enum Miss {
    NotFound,
    PoolUnresolved,
}

type Flight = tokio::sync::Mutex<Option<(u64, Miss)>>;
#[derive(Default)]
struct Limits {
    wallets: HashMap<(std::path::PathBuf, String), VecDeque<u64>>,
    items: HashMap<(std::path::PathBuf, u64, String, String), Arc<Flight>>,
}
const MAX_KEYS: usize = 4096;
const WINDOW: u64 = 60;
static LIMITS: LazyLock<Mutex<Limits>> = LazyLock::new(Default::default);

/// The item's single flight. `rate_limited` also counts the open against the
/// wallet's ten a minute: the public viewer, where anyone with a wallet can
/// start a discovery. The owner's own Home opens its held copies at will.
fn flight(
    state: &GatewayState,
    wallet: &str,
    asset: &ViewerChainAsset,
    chain: u64,
    now: u64,
    rate_limited: bool,
) -> Result<Arc<Flight>, UnlistedItemError> {
    use UnlistedItemError::RateLimited;
    let mut limits = LIMITS.lock().map_err(|_| RateLimited)?;
    if rate_limited {
        charge_wallet(&mut limits, state, wallet, now)?;
    }
    let key = (
        state.data_dir.clone(),
        chain,
        asset.ledger.clone(),
        asset.token_id.clone(),
    );
    if limits.items.len() >= MAX_KEYS {
        limits.items.retain(|_, f| {
            Arc::strong_count(f) > 1
                || f.try_lock()
                    .is_ok_and(|v| v.is_some_and(|(expires, _)| expires > now))
        });
        if limits.items.len() >= MAX_KEYS && !limits.items.contains_key(&key) {
            return Err(RateLimited);
        }
    }
    Ok(limits.items.entry(key).or_default().clone())
}

fn charge_wallet(
    limits: &mut Limits,
    state: &GatewayState,
    wallet: &str,
    now: u64,
) -> Result<(), UnlistedItemError> {
    use UnlistedItemError::RateLimited;
    let wallet = (state.data_dir.clone(), wallet.to_ascii_lowercase());
    if limits.wallets.len() >= MAX_KEYS {
        limits.wallets.retain(|_, times| {
            times
                .back()
                .is_some_and(|t| now.saturating_sub(*t) < WINDOW)
        });
        if limits.wallets.len() >= MAX_KEYS && !limits.wallets.contains_key(&wallet) {
            return Err(RateLimited);
        }
    }
    let times = limits.wallets.entry(wallet).or_default();
    times.retain(|t| now.saturating_sub(*t) < WINDOW);
    if times.len() >= 10 {
        return Err(RateLimited);
    }
    times.push_back(now);
    Ok(())
}

pub(in crate::api::gateway) async fn resolve_and_adopt_unlisted_item(
    state: &GatewayState,
    wallet: &str,
    asset: &ViewerChainAsset,
    chain: u64,
    now: u64,
) -> Result<String, UnlistedItemError> {
    use UnlistedItemError::*;
    let flight = flight(state, wallet, asset, chain, now, true)?;
    let mut miss = flight.lock().await;
    let namespace = format!("eip155:{chain}");
    let network = wallet_chain_namespace_network(&namespace).ok_or(AccessUnavailable)?;
    let request = format!("unlisted:{}:{}", asset.ledger, asset.token_id);
    item_access_at_head(
        state,
        &namespace,
        network,
        wallet,
        (&asset.ledger, &asset.token_id),
        &request,
    )
    .await
    .map_err(|error| {
        tracing::debug!(%error,"item access unavailable");
        AccessUnavailable
    })?
    .ok_or(NoAccess)?;
    if let Some((until, kind)) = *miss {
        if until > now {
            return Err(match kind {
                Miss::NotFound => NotFound,
                Miss::PoolUnresolved => PoolUnresolved,
            });
        }
    }
    let result = resolve_once(state, wallet, asset, chain, now, &namespace, network).await;
    let until = now.saturating_add(WINDOW);
    *miss = match &result {
        Err(NotFound) => Some((until, Miss::NotFound)),
        Err(PoolUnresolved) => Some((until, Miss::PoolUnresolved)),
        _ => None,
    };
    result
}

async fn resolve_once(
    state: &GatewayState,
    wallet: &str,
    asset: &ViewerChainAsset,
    chain: u64,
    now: u64,
    namespace: &str,
    network: &str,
) -> Result<String, UnlistedItemError> {
    use UnlistedItemError::*;
    // A queued caller proves its own access, then reuses the first caller's listing.
    match resolve_local_mint(&state.data_dir, chain, asset, now) {
        Ok(mint) => return Ok(mint),
        Err(PublicWebViewerError::NotListedHere) => (),
        Err(_) => return Err(NotFound),
    }
    if let Some(package) = crate::protected_content_runtime::granted_viewer_listing(
        &state.data_dir,
        namespace,
        &asset.ledger,
        &asset.token_id,
        now,
    )
    .map_err(Backend)?
    {
        check_folder(asset, &package.metadata_cid)?;
        return Ok(package.mint_id);
    }
    let verified = verify_market_item_binding(
        state,
        &MarketListingStart::Item {
            ledger: asset.ledger.clone(),
            token_id: asset.token_id.clone(),
        },
    )
    .await
    .map_err(|e| match e {
        MarketListingRefusal::Unavailable(_) => AccessUnavailable,
        MarketListingRefusal::NoHolder => PoolUnresolved,
        _ => NotFound,
    })?;
    let item = &verified.item;
    if item.chain_namespace != namespace || item.network != network {
        return Err(NotFound);
    }
    check_folder(asset, &verified.folder_cid)?;
    let metadata = verified.metadata.as_ref().ok_or(PoolUnresolved)?;
    let kid = item.kid.as_deref().ok_or(if verified.kid_unreadable {
        AccessUnavailable
    } else {
        NotFound
    })?;
    let dataset = crate::protected_content_market::shared_read_dataset(metadata)
        .map_err(Backend)?
        .ok_or(PoolUnresolved)?;
    if dataset.pool_mint_share_b64.is_none() {
        return Err(PoolUnresolved);
    }
    let evidence = runtime_custody_access_on_chain(
        state,
        network,
        namespace,
        kid,
        wallet,
        &format!("unlisted:{}:{}:kid", asset.ledger, asset.token_id),
        None,
    )
    .await
    .map_err(|_| AccessUnavailable)?
    .ok_or(NoAccess)?;
    let registry = state.provider_registry.as_ref().ok_or(AccessUnavailable)?;
    let listing = crate::protected_content_runtime::bind_granted_listing(
        &state.data_dir,
        registry,
        item,
        &format!("elastos://{}", verified.folder_cid),
        &dataset,
        wallet,
        &evidence,
    )
    .await
    .map_err(|e| {
        if crate::protected_content_runtime::RuntimeCustodyElsewhere::is(&e) {
            PoolUnresolved
        } else {
            Backend(e)
        }
    })?;
    Ok(listing.package.mint_id)
}

fn check_folder(asset: &ViewerChainAsset, cid: &str) -> Result<(), UnlistedItemError> {
    if asset
        .metadata_uri
        .as_deref()
        .is_some_and(|uri| token_uri_folder_cid(uri).as_deref() != Some(cid))
    {
        return Err(UnlistedItemError::NoAccess);
    }
    Ok(())
}

impl From<UnlistedItemError> for PublicWebViewerError {
    fn from(error: UnlistedItemError) -> Self {
        match error {
            UnlistedItemError::NoAccess => Self::Forbidden,
            UnlistedItemError::AccessUnavailable => Self::Backend,
            UnlistedItemError::NotFound => Self::NotFound,
            UnlistedItemError::PoolUnresolved => Self::PoolUnresolved,
            UnlistedItemError::RateLimited => Self::TooManyRequests(WINDOW),
            UnlistedItemError::Backend(error) => {
                tracing::debug!(%error,"unlisted item adoption failed");
                Self::Backend
            }
        }
    }
}

/// Prove the current wallet's grant before reading the folder, even when
/// this Home has a completed purchase under an older account.
pub(super) async fn open_home_item(
    state: &GatewayState,
    authority: &RuntimeWalletAuthority,
    registry: &Arc<ProviderRegistry>,
    principal: &str,
    claim: &crate::protected_content_market::RuntimeMarketBuyItemClaim,
    purchase: Option<&crate::protected_content_market::RuntimeMarketPurchaseRecord>,
) -> anyhow::Result<String> {
    use crate::protected_content_runtime::{
        RuntimeCustodyDownloadRefusal, RuntimeCustodyElsewhere,
    };
    let namespace = &claim.chain_namespace;
    if wallet_chain_namespace_network(namespace) != Some(claim.network.as_str()) {
        return Err(download_denied_missing!()());
    }
    let chain = runtime_custody_purchase_chain_id(namespace).map_err(download_denied!())?;
    let account = resolve_runtime_custody_buyer_account(state, authority, namespace)
        .await
        .map_err(download_denied!())?;
    let asset = ViewerChainAsset {
        ledger: claim.ledger.to_ascii_lowercase(),
        token_id: claim.token_id.to_ascii_lowercase(),
        metadata_uri: None,
    };
    let now = crate::auth::now_ts();
    let flight = flight(state, &account.address, &asset, chain, now, false)
        .map_err(download_unavailable!())?;
    let mut miss = flight.lock().await;
    let request = format!("download-item:{}:{}", asset.ledger, asset.token_id);
    item_access_at_head(
        state,
        namespace,
        &claim.network,
        &account.address,
        (&asset.ledger, &asset.token_id),
        &request,
    )
    .await
    .map_err(download_unavailable!())?
    .ok_or_else(|| RuntimeCustodyDownloadRefusal::NoAccess.error())?;
    if miss.is_some_and(|(until, kind)| until > now && matches!(kind, Miss::PoolUnresolved)) {
        return Err(RuntimeCustodyElsewhere::error());
    }
    let result = if let Some(purchase) = purchase {
        open_completed_copy(state, registry, principal, purchase).await
    } else {
        runtime_custody_granted_copy_mint(state, &account, registry, principal, claim).await
    };
    if result.as_ref().is_err_and(RuntimeCustodyElsewhere::is) {
        *miss = Some((now.saturating_add(WINDOW), Miss::PoolUnresolved));
    }
    result
}
