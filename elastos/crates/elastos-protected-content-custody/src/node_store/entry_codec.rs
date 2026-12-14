use super::*;

pub(super) fn encode_entry(
    node_public_key: NodePublicKey,
    entry: &StoreEntryV1,
) -> Result<Vec<u8>, NodeLocalShareStoreErrorV1> {
    if entry.record_bytes.is_empty() || entry.record_bytes.len() > MAX_RECORD_BYTES {
        return Err(NodeLocalShareStoreErrorV1::Unavailable);
    }
    if entry.signed_provisioning_bytes.is_empty()
        || entry.signed_provisioning_bytes.len() > MAX_SIGNED_PROVISIONING_BYTES
    {
        return Err(NodeLocalShareStoreErrorV1::Unavailable);
    }
    let record_len = u32::try_from(entry.record_bytes.len())
        .map_err(|_| NodeLocalShareStoreErrorV1::Unavailable)?;
    let signed_len = u32::try_from(entry.signed_provisioning_bytes.len())
        .map_err(|_| NodeLocalShareStoreErrorV1::Unavailable)?;
    let (magic, proof, proof_limit) = match &entry.authority {
        ShareAuthority::Root => (STORE_MAGIC, None, 0),
        ShareAuthority::PoolMint(bytes) => {
            (POOL_STORE_MAGIC, Some(bytes), MAX_POOL_MINT_SHARE_BYTES)
        }
        ShareAuthority::Handoff(bytes) => (
            HANDOFF_STORE_MAGIC,
            Some(bytes),
            MAX_REMOTE_SHARE_ADMISSION_BYTES_V1,
        ),
        ShareAuthority::Remote(bytes) => (
            REMOTE_STORE_MAGIC,
            Some(bytes),
            MAX_REMOTE_SHARE_ADMISSION_BYTES_V1,
        ),
    };
    if proof.is_some_and(|bytes| bytes.is_empty() || bytes.len() > proof_limit) {
        return Err(NodeLocalShareStoreErrorV1::Unavailable);
    }
    let mut payload = Vec::with_capacity(
        POOL_STORE_HEADER_BYTES
            + entry.record_bytes.len()
            + entry.signed_provisioning_bytes.len()
            + proof.map_or(0, Vec::len),
    );
    payload.extend_from_slice(magic);
    payload.extend_from_slice(node_public_key.as_bytes());
    payload.extend_from_slice(entry.slot_hash.as_bytes());
    payload.extend_from_slice(&entry.accepted_at.to_be_bytes());
    payload.extend_from_slice(&record_len.to_be_bytes());
    payload.extend_from_slice(&signed_len.to_be_bytes());
    payload.extend_from_slice(entry.receipt_hash.as_bytes());
    if let Some(proof) = proof {
        let proof_len =
            u32::try_from(proof.len()).map_err(|_| NodeLocalShareStoreErrorV1::Unavailable)?;
        payload.extend_from_slice(&proof_len.to_be_bytes());
    }
    payload.extend_from_slice(&entry.record_bytes);
    payload.extend_from_slice(&entry.signed_provisioning_bytes);
    if let Some(proof) = proof {
        payload.extend_from_slice(proof);
    }
    if payload.len() + STORE_DIGEST_BYTES > MAX_STORE_FILE_BYTES {
        return Err(NodeLocalShareStoreErrorV1::Unavailable);
    }
    let digest = store_integrity_digest(&payload);
    let mut bytes = payload;
    bytes.extend_from_slice(&digest);
    Ok(bytes)
}

pub(super) fn decode_entry(
    bytes: &[u8],
    expected_slot_hash: Digest32,
    expected_node_public_key: NodePublicKey,
) -> Result<StoreEntryV1, NodeLocalShareStoreErrorV1> {
    if bytes.len() < STORE_HEADER_BYTES + STORE_DIGEST_BYTES || bytes.len() > MAX_STORE_FILE_BYTES {
        return Err(NodeLocalShareStoreErrorV1::Corrupt);
    }
    let (payload, digest) = bytes.split_at(bytes.len() - STORE_DIGEST_BYTES);
    let magic = &payload[..8];
    let proof_limit = match magic {
        magic if magic == STORE_MAGIC => 0,
        magic if magic == POOL_STORE_MAGIC => MAX_POOL_MINT_SHARE_BYTES,
        magic if magic == REMOTE_STORE_MAGIC || magic == HANDOFF_STORE_MAGIC => {
            MAX_REMOTE_SHARE_ADMISSION_BYTES_V1
        }
        _ => return Err(NodeLocalShareStoreErrorV1::Corrupt),
    };
    if store_integrity_digest(payload) != digest {
        return Err(NodeLocalShareStoreErrorV1::Corrupt);
    }
    if payload[8..40] != *expected_node_public_key.as_bytes() {
        return Err(NodeLocalShareStoreErrorV1::Corrupt);
    }
    let slot_hash = Digest32::new(
        payload[40..72]
            .try_into()
            .map_err(|_| NodeLocalShareStoreErrorV1::Corrupt)?,
    );
    if slot_hash != expected_slot_hash {
        return Err(NodeLocalShareStoreErrorV1::Corrupt);
    }
    let accepted_at = u64::from_be_bytes(
        payload[72..80]
            .try_into()
            .map_err(|_| NodeLocalShareStoreErrorV1::Corrupt)?,
    );
    let record_len = u32::from_be_bytes(
        payload[80..84]
            .try_into()
            .map_err(|_| NodeLocalShareStoreErrorV1::Corrupt)?,
    ) as usize;
    let signed_len = u32::from_be_bytes(
        payload[84..88]
            .try_into()
            .map_err(|_| NodeLocalShareStoreErrorV1::Corrupt)?,
    ) as usize;
    let receipt_hash = Digest32::new(
        payload[88..120]
            .try_into()
            .map_err(|_| NodeLocalShareStoreErrorV1::Corrupt)?,
    );
    if record_len == 0 || record_len > MAX_RECORD_BYTES {
        return Err(NodeLocalShareStoreErrorV1::Corrupt);
    }
    if signed_len == 0 || signed_len > MAX_SIGNED_PROVISIONING_BYTES {
        return Err(NodeLocalShareStoreErrorV1::Corrupt);
    }
    let (header_len, proof_len) = if proof_limit > 0 {
        if payload.len() < POOL_STORE_HEADER_BYTES {
            return Err(NodeLocalShareStoreErrorV1::Corrupt);
        }
        let length = u32::from_be_bytes(
            payload[STORE_HEADER_BYTES..POOL_STORE_HEADER_BYTES]
                .try_into()
                .map_err(|_| NodeLocalShareStoreErrorV1::Corrupt)?,
        ) as usize;
        if length == 0 || length > proof_limit {
            return Err(NodeLocalShareStoreErrorV1::Corrupt);
        }
        (POOL_STORE_HEADER_BYTES, length)
    } else {
        (STORE_HEADER_BYTES, 0)
    };
    let expected_len = header_len
        .checked_add(record_len)
        .and_then(|value| value.checked_add(signed_len))
        .and_then(|value| value.checked_add(proof_len))
        .ok_or(NodeLocalShareStoreErrorV1::Corrupt)?;
    if payload.len() != expected_len {
        return Err(NodeLocalShareStoreErrorV1::Corrupt);
    }
    let record_start = header_len;
    let signed_start = record_start + record_len;
    let proof_start = signed_start + signed_len;
    let authority = match magic {
        magic if magic == POOL_STORE_MAGIC => {
            ShareAuthority::PoolMint(payload[proof_start..].to_vec())
        }
        magic if magic == HANDOFF_STORE_MAGIC => {
            ShareAuthority::Handoff(payload[proof_start..].to_vec())
        }
        magic if magic == REMOTE_STORE_MAGIC => {
            ShareAuthority::Remote(payload[proof_start..].to_vec())
        }
        _ => ShareAuthority::Root,
    };
    Ok(StoreEntryV1 {
        slot_hash,
        accepted_at,
        record_bytes: payload[record_start..signed_start].to_vec(),
        signed_provisioning_bytes: payload[signed_start..proof_start].to_vec(),
        authority,
        receipt_hash,
    })
}
