//! Private custody command for a deferred pool mint handoff share.

use serde::{Deserialize, Serialize};

pub const PROVISION_HANDOFF_SHARE_CHILD_OP: &str = "provision_handoff_share";

#[derive(Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum ProvisionHandoffShareCommandV1 {
    ProvisionHandoffShare {
        pool_authority: [u8; 32],
        mint_handoff: String,
        descriptor: Vec<u8>,
    },
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HandoffShareProvisionReplyV1 {
    pub selected_node_public_key: [u8; 32],
    pub record_sha256: [u8; 32],
    pub record_bytes: u32,
    pub provisioning_id: [u8; 32],
    pub provisioning_operation_hash: [u8; 32],
    pub receipt_hash: [u8; 32],
    pub acknowledged_operation_hash: [u8; 32],
    pub already_stored: bool,
}
