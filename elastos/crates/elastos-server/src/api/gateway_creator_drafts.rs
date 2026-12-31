//! Editable Creator forms, private to the signed-in person. A draft only
//! points at its Library source. Saving or discarding never touches a mint.
use super::*;
use crate::auth::{self, PrincipalRootObjectPrecondition, PrincipalRootObjectWriteConflict};
use base64::Engine as _;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;

const DIRECTORY: &str = ".AppData/ElastOS/Creator";
const SCHEMA: &str = "elastos.creator.drafts/v1";
const MAX_STORE: usize = 8 * 1024 * 1024;
pub(super) const MAX_REQUEST: usize = 3 * 1024 * 1024;

pub(super) fn protected_root(root: &str) -> auth::PrincipalRootProtectedObjectDeclarationV1 {
    auth::PrincipalRootProtectedObjectDeclarationV1::root(format!("{root}/{DIRECTORY}"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Change {
    id: String,
    if_revision: u64,
    // Only an explicit null discards a draft. A missing field is an error.
    draft: Value,
}

// Keep additions made by a newer Home across a downgrade and a later save.
// Only the API accepts new client data, through Draft::valid_input.
type Extensions = BTreeMap<String, Value>;

#[derive(Serialize, Deserialize)]
struct Shelf {
    schema: String,
    revision: u64,
    drafts: Vec<Entry>,
    #[serde(flatten)]
    extra: Extensions,
}

#[derive(Serialize, Deserialize)]
struct Entry {
    id: String,
    revision: u64,
    draft: Draft,
    #[serde(flatten)]
    extra: Extensions,
}

#[derive(Serialize, Deserialize)]
struct Draft {
    source: Source,
    // Preserve partially entered text (including amounts) until publish.
    fields: BTreeMap<String, Value>,
    royalties: Vec<Payee>,
    preview_seconds: u8,
    thumbnail: Option<Thumbnail>,
    #[serde(flatten)]
    extra: Extensions,
}

#[derive(Serialize, Deserialize)]
struct Source {
    uri: String,
    revision: String,
    name: String,
    #[serde(flatten)]
    extra: Extensions,
}

#[derive(Serialize, Deserialize)]
struct Payee {
    address: String,
    royalty: String,
    #[serde(flatten)]
    extra: Extensions,
}

#[derive(Serialize, Deserialize)]
struct Thumbnail {
    mime: String,
    bytes_base64: String,
    #[serde(flatten)]
    extra: Extensions,
}

fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

fn known_field(name: &str) -> bool {
    matches!(
        name,
        "title"
            | "description"
            | "category"
            | "access_method"
            | "copies"
            | "price"
            | "token"
            | "channel"
            | "manual"
            | "pool"
            | "reseller_cut"
            | "adult"
            | "ai_training"
    )
}

impl Draft {
    fn valid_input(&self, root: &str) -> bool {
        self.extra.is_empty()
            && self.source.extra.is_empty()
            && self.royalties.iter().all(|row| row.extra.is_empty())
            && self
                .thumbnail
                .as_ref()
                .is_none_or(|cover| cover.extra.is_empty())
            && self.fields.keys().all(|name| known_field(name))
            && self.valid(root)
    }

    // Carry extra fields with the object they described, even when the
    // current form changes the order of payees or replaces its cover.
    fn preserve_extensions(&mut self, mut old: Draft) {
        self.extra = old.extra;
        self.fields.extend(
            old.fields
                .into_iter()
                .filter(|(name, _)| !known_field(name)),
        );
        if self.source.uri == old.source.uri && self.source.revision == old.source.revision {
            self.source.extra = old.source.extra;
        }
        if let (Some(cover), Some(previous)) = (&mut self.thumbnail, old.thumbnail) {
            if cover.mime == previous.mime && cover.bytes_base64 == previous.bytes_base64 {
                cover.extra = previous.extra;
            }
        }
        for row in &mut self.royalties {
            if let Some(index) = old
                .royalties
                .iter()
                .position(|item| item.address == row.address)
            {
                row.extra = old.royalties.remove(index).extra;
            }
        }
    }

    fn valid(&self, root: &str) -> bool {
        let file = &self.source;
        let Some(relative) = file.uri.strip_prefix(&format!("{root}/")) else {
            return false;
        };
        file.uri.len() <= 2048
            && !file.uri.chars().any(char::is_control)
            && !relative
                .split('/')
                .any(|part| matches!(part, "" | "." | ".."))
            && !file.name.trim().is_empty()
            && file.name.len() <= 1024
            && !file.name.contains('/')
            && !file.revision.trim().is_empty()
            && file.revision.len() <= 128
            && self.preview_seconds <= 60
            && self.preview_seconds.is_multiple_of(5)
            && self.royalties.len() <= 64
            && self
                .royalties
                .iter()
                .all(|payee| payee.address.len() <= 256 && payee.royalty.len() <= 64)
            && self.fields.iter().all(|(field, value)| {
                !known_field(field)
                    || value.as_str().is_some_and(|text| {
                        text.len() <= if field == "description" { 65536 } else { 4096 }
                    })
            })
            && self.thumbnail.as_ref().is_none_or(|cover| {
                cover.mime.starts_with("image/")
                    && cover.mime.len() <= 128
                    && base64::engine::general_purpose::STANDARD
                        .decode(&cover.bytes_base64)
                        .is_ok_and(|bytes| {
                            !bytes.is_empty()
                                && bytes.len()
                                    <= crate::library::RUNTIME_CUSTODY_THUMBNAIL_MAX_BYTES
                        })
            })
    }
}

pub(super) async fn get(State(state): State<GatewayState>, headers: HeaderMap) -> Response {
    access(&state.data_dir, &headers, None)
}

pub(super) async fn put(
    State(state): State<GatewayState>,
    headers: HeaderMap,
    Json(change): Json<Change>,
) -> Response {
    access(&state.data_dir, &headers, Some(change))
}

fn access(data: &Path, headers: &HeaderMap, change: Option<Change>) -> Response {
    let context = match require_home_projection_launch_token_context(
        data,
        headers,
        CREATOR_CAPSULE_ID,
        CREATOR_CAPSULE_ID,
    ) {
        Ok(context) => context,
        Err(err) => return home_error_response(err),
    };
    match store(data, &context.principal_id, change) {
        Ok(response) => ([("cache-control", "no-store")], Json(response)).into_response(),
        Err(status) => status.into_response(),
    }
}

fn store(data: &Path, principal: &str, change: Option<Change>) -> Result<Value, StatusCode> {
    let root = auth::principal_localhost_root(principal);
    let uri = format!("{root}/{DIRECTORY}/drafts.json");
    let unavailable = StatusCode::INTERNAL_SERVER_ERROR;
    let path = rooted_localhost_fs_path(data, &uri).ok_or(unavailable)?;
    let (mut shelf, previous) = match std::fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => (
            Shelf {
                schema: SCHEMA.into(),
                revision: 0,
                drafts: vec![],
                extra: Extensions::new(),
            },
            None,
        ),
        Ok(metadata) if metadata.is_file() => {
            let bytes = auth::read_principal_root_object(data, principal, &root, &uri, &path)
                .map_err(|_| unavailable)?;
            if bytes.len() > MAX_STORE {
                return Err(unavailable);
            }
            let shelf: Shelf = serde_json::from_slice(&bytes).map_err(|_| unavailable)?;
            if shelf.schema != SCHEMA
                || shelf
                    .drafts
                    .iter()
                    .any(|record| !valid_id(&record.id) || !record.draft.valid(&root))
            {
                return Err(unavailable);
            }
            (
                shelf,
                Some(auth::principal_root_object_revision(
                    principal, &uri, &bytes,
                )),
            )
        }
        _ => return Err(unavailable),
    };
    let Some(change) = change else {
        return serde_json::to_value(shelf).map_err(|_| unavailable);
    };
    let draft: Option<Draft> =
        serde_json::from_value(change.draft).map_err(|_| StatusCode::BAD_REQUEST)?;
    if !valid_id(&change.id)
        || draft
            .as_ref()
            .is_some_and(|draft| !draft.valid_input(&root))
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let current = shelf.drafts.iter().position(|entry| entry.id == change.id);
    if change.if_revision != current.map_or(0, |index| shelf.drafts[index].revision)
        || (current.is_none() && draft.is_none())
    {
        return Err(StatusCode::CONFLICT);
    }
    shelf.revision = shelf.revision.checked_add(1).ok_or(unavailable)?;
    let previous_entry = current.map(|index| shelf.drafts.remove(index));
    if let Some(mut draft) = draft {
        let extra = if let Some(entry) = previous_entry {
            draft.preserve_extensions(entry.draft);
            entry.extra
        } else {
            Extensions::new()
        };
        shelf.drafts.insert(
            0,
            Entry {
                id: change.id,
                revision: shelf.revision,
                draft,
                extra,
            },
        );
    }
    let bytes = serde_json::to_vec(&shelf).map_err(|_| unavailable)?;
    if bytes.len() > MAX_STORE || shelf.drafts.len() > 32 {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    // Per-record revision protects a stale editor. The file precondition also
    // protects a simultaneous change to a different draft in another window.
    let precondition = previous.as_deref().map_or(
        PrincipalRootObjectPrecondition::Absent,
        PrincipalRootObjectPrecondition::Revision,
    );
    auth::write_principal_root_object_if_revision(
        data,
        principal,
        &root,
        &uri,
        &path,
        &bytes,
        precondition,
    )
    .map_err(|err| {
        if err.is::<PrincipalRootObjectWriteConflict>() {
            StatusCode::CONFLICT
        } else {
            unavailable
        }
    })?;
    Ok(serde_json::json!({"revision":shelf.revision}))
}
