use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use rand::RngCore as _;

use super::{now_ts, HomeLaunchTokenContext};

pub(super) const LIBRARY_PREVIEW_TICKET_TTL_SECS: u64 = 15 * 60;
const MAX_LIBRARY_PREVIEW_TICKETS: usize = 512;
pub(super) const INLINE_PREVIEW_MEDIA_CSP: &str = "sandbox; default-src 'none'; media-src 'self'";
pub(super) const DOWNLOAD_ATTACHMENT_CSP: &str = "sandbox; default-src 'none'";

pub(super) fn is_inline_preview_media_mime(mime: &str) -> bool {
    let essence = mime
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    (essence.starts_with("audio/") || essence.starts_with("video/"))
        && essence.len() > 6
        && essence
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'.' | b'+' | b'_'))
}

pub(super) fn uri_supports_inline_preview_media(uri: &str) -> bool {
    is_inline_preview_media_mime(crate::library::mime_for_name(uri))
}

#[derive(Clone)]
struct LibraryPreviewTicketEntry {
    context: HomeLaunchTokenContext,
    uri: String,
    expires_at: u64,
}

static LIBRARY_PREVIEW_TICKETS: OnceLock<Mutex<HashMap<String, LibraryPreviewTicketEntry>>> =
    OnceLock::new();

fn ticket_store() -> &'static Mutex<HashMap<String, LibraryPreviewTicketEntry>> {
    LIBRARY_PREVIEW_TICKETS.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(super) fn mint_library_preview_ticket(context: &HomeLaunchTokenContext, uri: &str) -> String {
    let mut raw = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut raw);
    let ticket = hex::encode(raw);
    let now = now_ts();
    let mut store = ticket_store()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    store.retain(|_, entry| entry.expires_at > now);
    if store.len() >= MAX_LIBRARY_PREVIEW_TICKETS {
        if let Some(oldest_key) = store
            .iter()
            .min_by_key(|(_, entry)| entry.expires_at)
            .map(|(key, _)| key.clone())
        {
            store.remove(&oldest_key);
        }
    }
    store.insert(
        ticket.clone(),
        LibraryPreviewTicketEntry {
            context: context.clone(),
            uri: uri.to_string(),
            expires_at: now.saturating_add(LIBRARY_PREVIEW_TICKET_TTL_SECS),
        },
    );
    ticket
}

pub(super) fn resolve_library_preview_ticket(
    data_dir: &std::path::Path,
    ticket: &str,
    uri: &str,
) -> anyhow::Result<HomeLaunchTokenContext> {
    let trimmed = ticket.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        anyhow::bail!("home launch token preview ticket is invalid");
    }
    let now = now_ts();
    let entry = {
        let mut store = ticket_store()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        store.retain(|_, entry| entry.expires_at > now);
        store.get(trimmed).cloned()
    };
    let Some(entry) = entry else {
        anyhow::bail!("home launch token preview ticket is invalid or expired");
    };
    if entry.uri != uri {
        anyhow::bail!("home launch token preview ticket does not match requested URI");
    }
    if !uri_supports_inline_preview_media(uri) {
        anyhow::bail!("home launch token preview ticket target is not audio or video media");
    }
    if let Some(proof_binding_id) = entry.context.proof_binding_id.as_deref() {
        let grant = crate::auth::load_active_session_grant(
            &crate::api::gateway::gateway_home_token::home_launch_auth_data_dir(data_dir),
            &entry.context.session_id,
            now,
        )
        .map_err(|_| anyhow::anyhow!("home launch token session is no longer active"))?;
        if grant.principal_id != entry.context.principal_id
            || grant.proof_binding_id != proof_binding_id
            || grant.grant_id != entry.context.grant_id
        {
            anyhow::bail!("home launch token authority context mismatch");
        }
    }
    Ok(entry.context)
}

pub(in crate::api::gateway) fn admitted_library_preview_ticket(
    data_dir: &std::path::Path,
    path: &str,
    query: Option<&str>,
) -> bool {
    if path != "/api/provider/object/download/raw" {
        return false;
    }
    let mut uri = None;
    let mut ticket = None;
    let mut has_archive = false;
    let mut has_forbidden_query_token = false;
    for (key, value) in url::form_urlencoded::parse(query.unwrap_or_default().as_bytes()) {
        match key.as_ref() {
            "uri" => {
                let trimmed = value.trim();
                if !trimmed.is_empty() {
                    if uri.is_some() {
                        return false;
                    }
                    uri = Some(trimmed.to_string());
                }
            }
            "preview_ticket" => {
                if ticket.is_some() {
                    return false;
                }
                ticket = Some(value.trim().to_string());
            }
            "archive" if !value.trim().is_empty() => has_archive = true,
            "home_token" | "x-elastos-home-token" | "token" => has_forbidden_query_token = true,
            _ => {}
        }
    }
    if has_archive || has_forbidden_query_token {
        return false;
    }
    let (Some(uri), Some(ticket)) = (uri, ticket) else {
        return false;
    };
    resolve_library_preview_ticket(data_dir, &ticket, &uri).is_ok()
}
