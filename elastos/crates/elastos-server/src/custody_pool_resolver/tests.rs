//! Plan B T4.3: known pools, the resolver's sources and the Carrier route of
//! a pool call.

use super::*;

use std::collections::VecDeque;
use std::sync::Mutex;

use elastos_protected_content_contracts::test_fixtures::{
    key_envelope_for, pool_bundle, pool_bundle_with, pool_descriptor_routed, pool_descriptor_with,
    pool_did, runtime_issuer, signing_key,
};
use elastos_protected_content_contracts::{
    CustodyEpochIssuerKeyV1, Digest32, EncryptedContentIdentityV1, PoolAddressAnyV1, PoolAddressV1,
    PoolAddressV2, PoolDidV1, PoolMemberRouteV1, ServePolicyV1, PQ_HYBRID_WRAP_PUBLIC_KEY_BYTES,
};
use x_wing::kem::Decapsulator as _;
use x_wing::KeyExport as _;

use crate::protected_content_config::tests::{owner_only_dir, safe_ancestor_tempdir};

const NOW: u64 = 2_000_000_000;

fn xwing(seed: u8) -> [u8; PQ_HYBRID_WRAP_PUBLIC_KEY_BYTES] {
    let secret = x_wing::DecapsulationKey::from([seed; x_wing::DECAPSULATION_KEY_SIZE]);
    secret.encapsulation_key().to_bytes().into()
}

/// A ticketless v3 descriptor (item 10, #388 A2), as a member's `describe`
/// answers.
fn descriptor(sequence: u64) -> SignedPoolDescriptorAnyV1 {
    pool_descriptor_with(
        &pool_bundle(xwing, NOW),
        sequence,
        ServePolicyV1::DEFAULT,
        None,
        runtime_issuer(0x43),
        NOW,
    )
    .into()
}

/// Teach a test reader two successive, verified descriptors through the same
/// add path as Custody. The successor uses distinct fixture key envelopes
/// and still advertises every member needed by the original epoch.
pub(crate) async fn learn_successor_retain_original_for_test(
    reader: &Path,
    original: SignedPoolDescriptorAnyV1,
    now: u64,
) -> SignedPoolDescriptorAnyV1 {
    let SignedPoolDescriptorAnyV1::V3(original_v3) = &original else {
        panic!("the baseline release descriptor must be v3");
    };
    let previous = original_v3.statement();
    let successor_epoch = pool_bundle(|seed| xwing(seed + 8), now);
    let successor_only = pool_descriptor_with(
        &successor_epoch,
        2,
        ServePolicyV1::DEFAULT,
        None,
        runtime_issuer(0x43),
        now,
    );
    let mut members = previous.members().to_vec();
    for member in successor_only.statement().members() {
        if !members
            .iter()
            .any(|kept| kept.node_public_key() == member.node_public_key())
        {
            members.push(member.clone());
        }
    }
    let updated = sign_successor_for_test(original_v3, successor_epoch, members);
    let address = address_for(*previous.pool());
    let transport = FakeTransport::describing(&[original.clone(), updated.clone()]);
    let client = PoolSessionClient::new(&transport);
    let write = crate::custody_consent::lock_custody_writes().await;
    let first = add_known_pool_with(&write, reader, &client, &address, now)
        .await
        .unwrap();
    assert_eq!(first.sequence, original.sequence());
    let newer = add_known_pool_with(&write, reader, &client, &address, now)
        .await
        .unwrap();
    assert_eq!(newer.sequence, updated.sequence());
    assert_eq!(known_pools(reader).unwrap(), vec![newer]);
    updated
}

pub(crate) async fn learn_pool_for_test(
    reader: &Path,
    descriptor: SignedPoolDescriptorAnyV1,
    now: u64,
) {
    let address = address_for(*descriptor.pool());
    let transport = FakeTransport::describing(&[descriptor]);
    let client = PoolSessionClient::new(&transport);
    let write = crate::custody_consent::lock_custody_writes().await;
    add_known_pool_with(&write, reader, &client, &address, now)
        .await
        .unwrap();
}

fn sign_successor_for_test(
    original: &elastos_protected_content_contracts::SignedPoolDescriptorV3,
    successor: elastos_protected_content_contracts::PoolEpochBundleV1,
    members: Vec<elastos_protected_content_contracts::PoolMemberV3>,
) -> SignedPoolDescriptorAnyV1 {
    use ed25519_dalek::Signer as _;
    use elastos_protected_content_contracts::test_fixtures::POOL_AUTHORITY_SEED;
    use elastos_protected_content_contracts::{PoolDescriptorStatementV3, SignedPoolDescriptorV3};

    let previous = original.statement();
    let mut epochs = vec![successor];
    epochs.extend_from_slice(previous.epochs());
    let statement = PoolDescriptorStatementV3::new(
        *previous.pool(),
        previous.sequence() + 1,
        epochs,
        members,
        *previous.serve_policy(),
        previous.mint_policy().clone(),
        previous.issued_at(),
        previous.expires_at(),
        previous.trust_mode(),
    )
    .unwrap();
    let signature = signing_key(POOL_AUTHORITY_SEED)
        .sign(&statement.canonical_bytes().unwrap())
        .to_bytes()
        .to_vec();
    SignedPoolDescriptorV3::new(statement, signature)
        .unwrap()
        .into()
}

const BOOTSTRAP_DID: &str = "did:key:z6MkPoolNode01";

fn bootstrap() -> PoolMemberRouteV2 {
    PoolMemberRouteV2::new(BOOTSTRAP_DID.to_string()).unwrap()
}

fn address_for(pool: PoolDidV1) -> String {
    crate::custody_pool_descriptor::encode_pool_address(
        &PoolAddressV2::new(pool, bootstrap()).unwrap(),
    )
    .unwrap()
}

/// A historical v1 address whose bootstrap carries a ticket, in the text
/// form an older Home wrote.
fn v1_address_with_ticket(pool: PoolDidV1) -> String {
    let address = PoolAddressV1::new(
        pool,
        PoolMemberRouteV1::new(BOOTSTRAP_DID.to_string(), Some("v1-ticket".to_string())).unwrap(),
    )
    .unwrap();
    format!(
        "{}{}",
        crate::custody_pool_descriptor::POOL_ADDRESS_TEXT_PREFIX,
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(address.canonical_bytes().unwrap())
    )
}

fn other_pool() -> PoolDidV1 {
    PoolDidV1::from_issuer(
        CustodyEpochIssuerKeyV1::new(signing_key(0x72).verifying_key().to_bytes()).unwrap(),
    )
}

fn data_dir() -> (tempfile::TempDir, PathBuf) {
    let dir = safe_ancestor_tempdir();
    let data_dir = dir.path().join("home");
    owner_only_dir(&data_dir);
    (dir, data_dir)
}

/// Answers `describe` from a script and records each call.
#[derive(Default)]
struct FakeTransport {
    hang: bool,
    answers: Mutex<VecDeque<Result<Value, PoolTransportError>>>,
    calls: Mutex<Vec<(PoolMemberRouteV2, &'static str, Value)>>,
}

impl FakeTransport {
    fn answering(answers: Vec<Result<Value, PoolTransportError>>) -> Self {
        Self {
            hang: false,
            answers: Mutex::new(answers.into()),
            calls: Mutex::default(),
        }
    }

    fn describing(descriptors: &[SignedPoolDescriptorAnyV1]) -> Self {
        Self::answering(
            descriptors
                .iter()
                .map(|descriptor| {
                    Ok(serde_json::json!({
                        "descriptor_b64": base64::engine::general_purpose::STANDARD
                            .encode(descriptor.canonical_bytes().unwrap()),
                    }))
                })
                .collect(),
        )
    }
}

#[async_trait::async_trait]
impl PoolSessionTransport for &FakeTransport {
    async fn call(
        &self,
        route: &PoolMemberRouteV2,
        op: &'static str,
        _class: PoolCallClass,
        body: Value,
    ) -> Result<Value, PoolTransportError> {
        self.calls.lock().unwrap().push((route.clone(), op, body));
        if self.hang {
            std::future::pending::<()>().await;
        }
        self.answers
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(Err(PoolTransportError::Unreachable))
    }
}

fn refusal_code(error: &anyhow::Error) -> &'static str {
    error
        .downcast_ref::<CustodyRefusal>()
        .map(CustodyRefusal::code)
        .unwrap_or("not a refusal")
}

#[tokio::test]
async fn known_pool_add_verifies_and_stores() {
    let (_dir, data_dir) = data_dir();
    let transport = FakeTransport::describing(&[descriptor(1), descriptor(4)]);
    let client = PoolSessionClient::new(&transport);
    let address = address_for(pool_did());

    let write = crate::custody_consent::lock_custody_writes().await;
    let view = add_known_pool_with(&write, &data_dir, &client, &address, NOW)
        .await
        .unwrap();
    assert_eq!(view.pool, pool_did().to_did_key().unwrap());
    assert_eq!(view.address, address);
    assert_eq!(view.sequence, 1);
    assert_eq!(view.members, 3);
    assert_eq!(view.servers, 3);
    assert_eq!(view.fetched_at, NOW);
    // The bootstrap member was asked `describe` for this pool.
    {
        let calls = transport.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, bootstrap());
        assert_eq!(calls[0].1, POOL_OP_DESCRIBE);
        assert_eq!(calls[0].2["pool"], pool_did().to_did_key().unwrap());
    }
    assert_eq!(known_pools(&data_dir).unwrap(), vec![view]);

    // Adding the same pool again replaces its descriptor; it is kept once.
    let view = add_known_pool_with(&write, &data_dir, &client, &address, NOW + 10)
        .await
        .unwrap();
    assert_eq!(view.sequence, 4);
    assert_eq!(known_pools(&data_dir).unwrap(), vec![view]);
    drop(write);

    // The known source hands the stored descriptor to the resolver.
    let source = KnownPoolSource::new(data_dir.clone(), Arc::new(ProviderRegistry::new()));
    let key_envelope = key_envelope_for(
        &pool_bundle(xwing, NOW),
        &EncryptedContentIdentityV1::new(Digest32::new([0x2b; 32]), 4096).unwrap(),
    );
    assert_eq!(source.candidates(&key_envelope).await, vec![descriptor(4)]);
}

#[tokio::test]
async fn known_pool_add_refuses_a_signed_fork_at_the_kept_sequence() {
    let (_dir, data_dir) = data_dir();
    let kept = descriptor(1);
    let fork = SignedPoolDescriptorAnyV1::from(pool_descriptor_with(
        &pool_bundle(xwing, NOW),
        1,
        ServePolicyV1 {
            max_servers_per_session: 2,
            ..ServePolicyV1::DEFAULT
        },
        None,
        runtime_issuer(0x43),
        NOW,
    ));
    assert_ne!(kept, fork);
    assert_eq!(kept.pool(), fork.pool());
    assert_eq!(kept.sequence(), fork.sequence());
    assert!(fork.verify(NOW).is_ok());
    let transport = FakeTransport::describing(&[kept.clone(), fork, kept.clone()]);
    let client = PoolSessionClient::new(&transport);
    let address = address_for(*kept.pool());
    let write = crate::custody_consent::lock_custody_writes().await;
    add_known_pool_with(&write, &data_dir, &client, &address, NOW)
        .await
        .unwrap();
    let refused = add_known_pool_with(&write, &data_dir, &client, &address, NOW)
        .await
        .expect_err("a different signed descriptor must not replace the same sequence");
    assert_eq!(refusal_code(&refused), "pool_invalid");
    assert_eq!(known_pool_descriptors(&data_dir), vec![kept.clone()]);
    add_known_pool_with(&write, &data_dir, &client, &address, NOW + 1)
        .await
        .unwrap();
    assert_eq!(known_pool_descriptors(&data_dir), vec![kept]);
}

#[tokio::test]
async fn known_pool_add_refuses_a_descriptor_for_another_pool() {
    let (_dir, data_dir) = data_dir();
    let write = crate::custody_consent::lock_custody_writes().await;

    // The address names another pool; its member answers with this one's.
    let transport = FakeTransport::describing(&[descriptor(1)]);
    let client = PoolSessionClient::new(&transport);
    let error = add_known_pool_with(&write, &data_dir, &client, &address_for(other_pool()), NOW)
        .await
        .unwrap_err();
    assert_eq!(refusal_code(&error), "pool_invalid");

    // The other refusals of S4-Q13.
    let error = add_known_pool_with(&write, &data_dir, &client, "elastos-pool:garbage", NOW)
        .await
        .unwrap_err();
    assert_eq!(refusal_code(&error), "bad_address");
    let unreachable = FakeTransport::answering(vec![Err(PoolTransportError::Unreachable)]);
    let error = add_known_pool_with(
        &write,
        &data_dir,
        &PoolSessionClient::new(&unreachable),
        &address_for(pool_did()),
        NOW,
    )
    .await
    .unwrap_err();
    assert_eq!(refusal_code(&error), "pool_unreachable");
    // A descriptor past its window does not verify.
    let stale = FakeTransport::describing(&[descriptor(1)]);
    let error = add_known_pool_with(
        &write,
        &data_dir,
        &PoolSessionClient::new(&stale),
        &address_for(pool_did()),
        NOW + 200_000,
    )
    .await
    .unwrap_err();
    assert_eq!(refusal_code(&error), "pool_invalid");

    assert!(known_pools(&data_dir).unwrap().is_empty());
    assert!(!known_pools_path(&data_dir).exists());
}

#[tokio::test]
async fn known_pools_file_is_owner_only_and_bounded() {
    use std::os::unix::fs::PermissionsExt as _;

    let (_dir, data_dir) = data_dir();
    let write = crate::custody_consent::lock_custody_writes().await;
    let transport = FakeTransport::describing(&[descriptor(1)]);
    add_known_pool_with(
        &write,
        &data_dir,
        &PoolSessionClient::new(&transport),
        &address_for(pool_did()),
        NOW,
    )
    .await
    .unwrap();
    let path = known_pools_path(&data_dir);
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // 32 pools are the limit: a 33rd is refused and nothing changes.
    let filler = KnownPoolEntry {
        address: "elastos-pool:filler".to_string(),
        descriptor_b64: String::new(),
        fetched_at: NOW,
    };
    let full = KnownPoolsFile {
        schema: KNOWN_POOLS_SCHEMA.to_string(),
        pools: vec![filler.clone(); MAX_KNOWN_POOLS],
    };
    store_known_pools(&write, &data_dir, &full).unwrap();
    let before = std::fs::read(&path).unwrap();
    let transport = FakeTransport::describing(&[descriptor(1)]);
    let error = add_known_pool_with(
        &write,
        &data_dir,
        &PoolSessionClient::new(&transport),
        &address_for(pool_did()),
        NOW,
    )
    .await
    .unwrap_err();
    assert_eq!(refusal_code(&error), "too_many_pools");
    assert_eq!(std::fs::read(&path).unwrap(), before);
    let over = KnownPoolsFile {
        schema: KNOWN_POOLS_SCHEMA.to_string(),
        pools: vec![filler; MAX_KNOWN_POOLS + 1],
    };
    assert_eq!(
        refusal_code(&store_known_pools(&write, &data_dir, &over).unwrap_err()),
        "too_many_pools"
    );

    // A file over its byte bound, or readable by others, is refused on read.
    write_owner_only_bytes(&path, &vec![b' '; MAX_KNOWN_POOLS_FILE_BYTES + 1]).unwrap();
    assert!(known_pools(&data_dir).is_err());
    store_known_pools(&write, &data_dir, &full).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(known_pools(&data_dir).is_err());
}

#[tokio::test]
async fn resolver_sources_order_own_served_known() {
    let (_dir, data_dir) = data_dir();
    let registry = Arc::new(ProviderRegistry::new());
    let names = home_pool_sources(&data_dir, registry.clone())
        .iter()
        .map(|source| source.name())
        .collect::<Vec<_>>();
    assert_eq!(names, ["own", "served", "known", "resolved"]);

    // With no pool of its own and none served, a known pool resolves.
    let write = crate::custody_consent::lock_custody_writes().await;
    let transport = FakeTransport::describing(&[descriptor(2)]);
    add_known_pool_with(
        &write,
        &data_dir,
        &PoolSessionClient::new(&transport),
        &address_for(pool_did()),
        NOW,
    )
    .await
    .unwrap();
    drop(write);
    let key_envelope = key_envelope_for(
        &pool_bundle(xwing, NOW),
        &EncryptedContentIdentityV1::new(Digest32::new([0x2b; 32]), 4096).unwrap(),
    );
    let resolved = home_pool_resolver(&data_dir, registry)
        .resolve(&key_envelope, &[], NOW)
        .await
        .unwrap();
    assert_eq!(resolved.source, "known");
    assert_eq!(resolved.descriptor.sequence(), 2);
}

/// Item 10: a buyer reaches every member of a resolved pool by its peer DID
/// through Carrier discovery, with a bounded answer wait; nothing in the
/// descriptor names a ticket.
#[test]
fn buyer_routes_every_member_by_peer_did() {
    let verified = descriptor(1).verify(NOW).unwrap();
    let buyer = KeptCardTickets::default();
    for member in verified.members() {
        for (class, wait) in [
            (PoolCallClass::Control, POOL_CONTROL_REPLY_WAIT_MS),
            (PoolCallClass::Read, POOL_READ_REPLY_WAIT_MS),
            (PoolCallClass::SealUpload, POOL_READ_REPLY_WAIT_MS),
            (PoolCallClass::SealFinalize, POOL_CONTROL_REPLY_WAIT_MS),
        ] {
            match carrier_route_for(member.route(), class, &buyer) {
                ProviderCarrierRoute::PeerDid {
                    peer_did,
                    timeout_ms,
                    reply_wait_ms,
                } => {
                    assert_eq!(peer_did, member.route().peer_did());
                    assert_eq!(timeout_ms, Some(POOL_CONNECT_TIMEOUT_MS));
                    assert_eq!(reply_wait_ms, Some(wait));
                }
                other => panic!("a buyer route is a peer DID: {other:?}"),
            }
        }
    }
}

/// A pool member that kept another member's node card dials that card's
/// ticket, still naming the peer and bounding the answer wait (S4-Q7); a
/// member without a kept card is reached by its peer DID.
#[test]
fn pool_member_dials_a_kept_card_and_bounds_its_answer_wait() {
    let carded = PoolMemberRouteV2::new("did:key:z6MkPoolNode02".to_string()).unwrap();
    let kept = KeptCardTickets::from([(
        "did:key:z6MkPoolNode02".to_string(),
        "card-ticket".to_string(),
    )]);
    match carrier_route_for(&carded, PoolCallClass::Control, &kept) {
        ProviderCarrierRoute::ConnectTicket {
            connect_ticket,
            peer_did,
            timeout_ms,
            reply_wait_ms,
        } => {
            assert_eq!(connect_ticket, "card-ticket");
            assert_eq!(peer_did.as_deref(), Some("did:key:z6MkPoolNode02"));
            assert_eq!(timeout_ms, Some(POOL_CONNECT_TIMEOUT_MS));
            assert_eq!(reply_wait_ms, Some(POOL_CONTROL_REPLY_WAIT_MS));
        }
        other => panic!("a kept-card route: {other:?}"),
    }
    assert!(matches!(
        carrier_route_for(&bootstrap(), PoolCallClass::Read, &kept),
        ProviderCarrierRoute::PeerDid { .. }
    ));
    // No verified route: nothing was sent. Anything else after an acting op
    // may have acted; `describe` never acts.
    let unavailable = ProviderError::Unavailable("no route".into());
    let timed_out = ProviderError::Io(std::io::Error::new(std::io::ErrorKind::TimedOut, "wait"));
    assert_eq!(
        pool_call_failure("session.open", &unavailable),
        PoolTransportError::Unreachable
    );
    assert_eq!(
        pool_call_failure("session.open", &timed_out),
        PoolTransportError::NoExactResult
    );
    assert_eq!(
        pool_call_failure(POOL_OP_DESCRIBE, &timed_out),
        PoolTransportError::Unreachable
    );
}

/// Item 10: the address this Home writes is the v2 form, with the bootstrap
/// member's peer DID only. A historical v1 address with a ticket still
/// adds its pool, and the ticket is never used: the bootstrap is asked by
/// its peer DID.
#[tokio::test]
async fn pool_address_carries_no_ticket() {
    let written = address_for(pool_did());
    match crate::custody_pool_descriptor::parse_pool_address(&written).unwrap() {
        PoolAddressAnyV1::V2(address) => {
            assert_eq!(address.bootstrap(), &bootstrap());
        }
        PoolAddressAnyV1::V1(_) => panic!("writers emit the v2 address"),
    }

    let (_dir, data_dir) = data_dir();
    let write = crate::custody_consent::lock_custody_writes().await;
    let transport = FakeTransport::describing(&[descriptor(1)]);
    let legacy = v1_address_with_ticket(pool_did());
    add_known_pool_with(
        &write,
        &data_dir,
        &PoolSessionClient::new(&transport),
        &legacy,
        NOW,
    )
    .await
    .unwrap();
    let calls = transport.calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, bootstrap());
    assert!(!calls[0].2.to_string().contains("v1-ticket"));
}

fn describe_answer(descriptor: &SignedPoolDescriptorAnyV1) -> Result<Value, PoolTransportError> {
    Ok(serde_json::json!({
        "descriptor_b64": base64::engine::general_purpose::STANDARD
            .encode(descriptor.canonical_bytes().unwrap()),
    }))
}

/// Answers every `describe` with `answer`, but only after `release`;
/// `entered` fires when a call arrives.
struct PausedTransport {
    answer: Value,
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

#[async_trait::async_trait]
impl PoolSessionTransport for &PausedTransport {
    async fn call(
        &self,
        _route: &PoolMemberRouteV2,
        _op: &'static str,
        _class: PoolCallClass,
        _body: Value,
    ) -> Result<Value, PoolTransportError> {
        self.entered.notify_one();
        self.release.notified().await;
        Ok(self.answer.clone())
    }
}

async fn add_answering(
    data_dir: &Path,
    address: &str,
    descriptor: SignedPoolDescriptorAnyV1,
) -> KnownPoolView {
    let write = crate::custody_consent::lock_custody_writes().await;
    let transport = FakeTransport::describing(&[descriptor]);
    add_known_pool_with(
        &write,
        data_dir,
        &PoolSessionClient::new(&transport),
        address,
        NOW,
    )
    .await
    .unwrap()
}

/// T43-F1: a refresh whose `describe` was paused while an Add stored a
/// newer descriptor rechecks the current entry under the lock and keeps the
/// newer one; an Add of an older descriptor keeps it too.
#[tokio::test]
async fn known_pool_refresh_keeps_a_newer_descriptor_stored_meanwhile() {
    let (_dir, data_dir) = data_dir();
    let address = address_for(pool_did());
    add_answering(&data_dir, &address, descriptor(1)).await;

    let paused = PausedTransport {
        answer: describe_answer(&descriptor(3)).unwrap(),
        entered: tokio::sync::Notify::new(),
        release: tokio::sync::Notify::new(),
    };
    let client = PoolSessionClient::new(&paused);
    let concurrent_add = async {
        paused.entered.notified().await;
        assert_eq!(
            add_answering(&data_dir, &address, descriptor(5))
                .await
                .sequence,
            5
        );
        paused.release.notify_one();
    };
    let (replaced, ()) = tokio::join!(refresh_known_pools(&data_dir, &client, NOW), concurrent_add);
    assert_eq!(replaced.unwrap(), 0, "the older answer replaces nothing");
    let kept = known_pools(&data_dir).unwrap();
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].sequence, 5);

    // The same monotonic rule on Add: an older answer keeps the newer entry.
    let view = add_answering(&data_dir, &address, descriptor(2)).await;
    assert_eq!(view.sequence, 5);
    assert_eq!(known_pools(&data_dir).unwrap(), vec![view]);
}

/// T43-F2: after the kept descriptor expired, its members' peer DIDs stay
/// discovery hints. With the bootstrap offline, a reachable member's newer
/// descriptor that verifies at now and is the pool's replaces it, and
/// resolution recovers. A hint's stale answer is never taken.
#[tokio::test]
async fn known_pool_refresh_after_expiry_reaches_a_kept_member() {
    let (_dir, data_dir) = data_dir();
    let address = address_for(pool_did());
    add_answering(&data_dir, &address, descriptor(1)).await;

    let later = NOW + 86_400 + 100;
    // Renewal authenticates the same bundle under a later descriptor
    // window. Rewriting the signed pool statement changes old envelopes'
    // binding even if the committee's keys are identical.
    let bundle = pool_bundle(xwing, NOW);
    let renewed: SignedPoolDescriptorAnyV1 = pool_descriptor_with(
        &bundle,
        2,
        ServePolicyV1::DEFAULT,
        None,
        runtime_issuer(0x43),
        later,
    )
    .into();
    let key_envelope = key_envelope_for(
        &bundle,
        &EncryptedContentIdentityV1::new(Digest32::new([0x2b; 32]), 4096).unwrap(),
    );
    let registry = Arc::new(ProviderRegistry::new());
    assert!(home_pool_resolver(&data_dir, registry.clone())
        .resolve(&key_envelope, &[], later)
        .await
        .is_err());

    // A member answering a descriptor that does not verify at now is skipped.
    let stale = FakeTransport::answering(vec![
        Err(PoolTransportError::Unreachable),
        describe_answer(&descriptor(2)),
    ]);
    let replaced = refresh_known_pools(&data_dir, &PoolSessionClient::new(&stale), later)
        .await
        .unwrap();
    assert_eq!(replaced, 0);

    let transport = FakeTransport::answering(vec![
        Err(PoolTransportError::Unreachable),
        describe_answer(&renewed),
    ]);
    let replaced = refresh_known_pools(&data_dir, &PoolSessionClient::new(&transport), later)
        .await
        .unwrap();
    assert_eq!(replaced, 1);
    {
        let calls = transport.calls.lock().unwrap();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].0, bootstrap());
        assert_ne!(calls[1].0, bootstrap(), "the bootstrap is asked once");
        assert!(descriptor(1)
            .verify(NOW)
            .unwrap()
            .members()
            .iter()
            .any(|member| member.route() == &calls[1].0));
    }
    let resolved = home_pool_resolver(&data_dir, registry)
        .resolve(&key_envelope, &[], later)
        .await
        .unwrap();
    assert_eq!(resolved.source, "known");
    assert_eq!(resolved.descriptor.sequence(), 2);
}

// ---------------------------------------------------------------------------
// Buyer content holders: the members of the pools this Home uses
// ---------------------------------------------------------------------------

/// Keeps the fixture pool (verified until `NOW + 1 day`) as the one pool this
/// Home uses, and answers its members' peer DIDs. Carrier's tests use it too.
pub(crate) async fn keep_fixture_known_pool_for_test(data_dir: &Path) -> Vec<String> {
    let kept = descriptor(1);
    let write = crate::custody_consent::lock_custody_writes().await;
    keep_known_pool_for_test(&write, data_dir, &address_for(pool_did()), &kept, NOW).unwrap();
    kept.verify(NOW)
        .unwrap()
        .members()
        .iter()
        .map(|member| member.route().peer_did().to_string())
        .collect()
}

/// The time the fixture pool is current at.
pub(crate) const FIXTURE_NOW: u64 = NOW;

#[tokio::test]
async fn a_buyer_with_one_known_pool_lists_its_members_as_holder_candidates() {
    let (_dir, data_dir) = data_dir();
    let members = keep_fixture_known_pool_for_test(&data_dir).await;
    assert!(!members.is_empty());
    assert_eq!(known_pool_member_peer_dids(&data_dir, NOW), members);
}

#[tokio::test]
async fn an_expired_retained_descriptor_keeps_release_holders_reachable() {
    let (_dir, data_dir) = data_dir();
    let members = keep_fixture_known_pool_for_test(&data_dir).await;
    // Past the descriptor's term: retained members remain release/content
    // hints, while signature verification remains mandatory.
    assert_eq!(
        known_pool_member_peer_dids(&data_dir, NOW + 30 * 86_400),
        members
    );

    // A descriptor whose signature does not verify.
    let (_other_dir, other) = self::data_dir();
    let SignedPoolDescriptorAnyV1::V3(good) = descriptor(1) else {
        panic!("writers emit v3");
    };
    let forged: SignedPoolDescriptorAnyV1 =
        elastos_protected_content_contracts::SignedPoolDescriptorV3::new(
            good.statement().clone(),
            vec![0; good.authority_signature().len()],
        )
        .unwrap()
        .into();
    let write = crate::custody_consent::lock_custody_writes().await;
    keep_known_pool_for_test(&write, &other, &address_for(pool_did()), &forged, NOW).unwrap();
    drop(write);
    assert!(known_pool_member_peer_dids(&other, NOW).is_empty());
}

#[test]
fn holder_candidates_are_bounded_and_unique() {
    let dids = (0..20).map(|index| format!("did:key:z6MkMember{index:02}"));
    let doubled = dids.clone().chain(dids);
    let bounded = bounded_unique_peer_dids(doubled);
    assert_eq!(bounded.len(), MAX_KNOWN_POOL_CONTENT_HOLDERS);
    assert_eq!(MAX_KNOWN_POOL_CONTENT_HOLDERS, 8);
    let unique: std::collections::BTreeSet<_> = bounded.iter().collect();
    assert_eq!(unique.len(), bounded.len());
}

#[test]
fn no_known_pools_means_no_holder_candidates() {
    let (_dir, data_dir) = data_dir();
    assert!(known_pool_member_peer_dids(&data_dir, NOW).is_empty());
}

// AUDIT-REPRO J4 (red tests, no fix).
mod audit_j4_resolver;

// AUDIT-REPRO J3 (red tests, no fix).
mod audit_j3_known_pool;

/// A peer's public descriptor service. It checks the real receiving Runtime
/// envelope instead of assuming that a custom test transport admitted it.
struct CurrentDescriptorProvider {
    descriptor: SignedPoolDescriptorAnyV1,
    describe_calls: std::sync::atomic::AtomicUsize,
}

#[async_trait::async_trait]
impl elastos_runtime::provider::Provider for CurrentDescriptorProvider {
    async fn handle(
        &self,
        _: elastos_runtime::provider::ResourceRequest,
    ) -> Result<elastos_runtime::provider::ResourceResponse, ProviderError> {
        Err(ProviderError::Provider(
            "descriptor fixture is invoke-only".into(),
        ))
    }

    fn schemes(&self) -> Vec<&'static str> {
        vec![TARGET_CUSTODY_POOL]
    }

    fn name(&self) -> &'static str {
        "current-descriptor-fixture"
    }

    async fn send_raw(&self, request: &Value) -> Result<Value, ProviderError> {
        let mut fields = request.as_object().unwrap().clone();
        let _source = crate::protected_content_runtime::custody_runtime_invocation_source(
            &mut fields,
            TARGET_CUSTODY_POOL,
            POOL_OP_DESCRIBE,
        )?;
        assert_eq!(
            request["_runtime_invocation"]["transport"],
            "carrier-provider-plane"
        );
        assert!(request["_runtime_invocation"]["carrier"]["source_endpoint_did"].is_string());
        assert_eq!(fields["op"], POOL_OP_DESCRIBE);
        assert_eq!(fields["pool"], self.descriptor.pool().to_did_key().unwrap());
        self.describe_calls.fetch_add(1, Ordering::SeqCst);
        Ok(serde_json::json!({
            "status": "ok",
            "data": { "descriptor_b64": base64::engine::general_purpose::STANDARD
                .encode(self.descriptor.canonical_bytes().unwrap()) },
        }))
    }
}

/// The receiving Carrier dispatcher and the production provider envelope are
/// exercised in process; no socket, contact grant or fixture bypass is used.
pub(crate) struct DescriptorDispatchCarrier {
    pub(crate) remote: Arc<ProviderRegistry>,
    pub(crate) remote_home: PathBuf,
    pub(crate) source: iroh::PublicKey,
}

#[async_trait::async_trait]
impl elastos_runtime::provider::ProviderCarrierInvoker for DescriptorDispatchCarrier {
    async fn invoke_carrier_provider(
        &self,
        _: &ProviderCarrierRoute,
        invocation: &ProviderInvocation,
        request: Value,
    ) -> Result<Value, ProviderError> {
        let data = serde_json::json!({
            "source": invocation.source,
            "target": invocation.target,
            "operation": invocation.op,
            "transfer": "json",
            "request": request,
        });
        let response = crate::carrier::carrier_provider_invoke_registry(
            &self.remote,
            &data,
            &self.source,
            crate::carrier::CarrierProviderCaller::Peer {
                data_dir: &self.remote_home,
                network: None,
            },
        )
        .await
        .map_err(|error| ProviderError::Provider(error.to_string()))?;
        if response["ok"] != true {
            return Err(ProviderError::Provider(format!(
                "descriptor dispatch refused: {response}"
            )));
        }
        Ok(response["result"].clone())
    }
}

async fn serving_descriptor(
    owner: PathBuf,
    descriptor: SignedPoolDescriptorAnyV1,
) -> (Arc<ProviderRegistry>, Arc<CurrentDescriptorProvider>) {
    let served = Arc::new(CurrentDescriptorProvider {
        descriptor,
        describe_calls: Default::default(),
    });
    let remote = Arc::new(ProviderRegistry::new());
    remote
        .register_runtime_provider_target(TARGET_CUSTODY_POOL, served.clone())
        .await
        .unwrap();
    std::fs::write(owner.join("config.toml"), "protected_content = true\n").unwrap();
    let registry = Arc::new(ProviderRegistry::new());
    registry
        .set_carrier_invoker(Arc::new(DescriptorDispatchCarrier {
            remote,
            remote_home: owner,
            source: iroh::SecretKey::from_bytes(&[0x79; 32]).public(),
        }))
        .await;
    (registry, served)
}

/// An isolated peer serving a currently valid, signed default pool descriptor.
pub(crate) async fn serving_default_pool_for_test(
    owner: PathBuf,
) -> (String, Arc<ProviderRegistry>) {
    let now = crate::auth::now_ts();
    let descriptor = pool_descriptor_with(
        &pool_bundle(xwing, now),
        1,
        ServePolicyV1::DEFAULT,
        None,
        runtime_issuer(0x43),
        now,
    );
    let address = address_for(pool_did());
    let (registry, _) = serving_descriptor(owner, descriptor.into()).await;
    (address, registry)
}

/// A same-epoch update is needed even while a cached descriptor verifies and
/// has more than a day left: real nodes may already enforce the next sequence.
#[tokio::test]
async fn live_same_epoch_reader_refreshes_current_descriptor_before_release() {
    let now = crate::auth::now_ts();
    let (_reader_temp, reader) = data_dir();
    let (_owner_temp, owner) = data_dir();
    let bundle = pool_bundle(xwing, now);
    let make = |sequence| {
        SignedPoolDescriptorAnyV1::from(pool_descriptor_with(
            &bundle,
            sequence,
            ServePolicyV1::DEFAULT,
            None,
            runtime_issuer(0x43),
            now,
        ))
    };
    let stale = make(1);
    let current = make(2);
    assert_eq!(stale.pool(), current.pool());
    let encrypted = EncryptedContentIdentityV1::new(Digest32::new([0x2b; 32]), 4096).unwrap();
    let envelope = same_epoch_real_envelope(&bundle, encrypted, now);
    let item = envelope.key_envelope_identity().unwrap();
    let write = crate::custody_consent::lock_custody_writes().await;
    keep_known_pool_for_test(&write, &reader, &address_for(*stale.pool()), &stale, now).unwrap();
    drop(write);
    // Durable node-side protection is real, not a fake evaluate response.
    let node_data = owner.join("node-data");
    owner_only_dir(&node_data);
    let high_water = custody_provider::PoolDescriptorHighWaterV1::new(&node_data);
    high_water
        .record(current.pool().issuer().as_bytes(), 2)
        .unwrap();
    assert!(!high_water
        .admits(stale.pool().issuer().as_bytes(), stale.sequence())
        .unwrap());
    let (registry, served) = serving_descriptor(owner, current.clone()).await;
    // This is the production resolver an independent reader's Open uses.
    let resolved = home_pool_resolver(&reader, registry)
        .resolve(&item, &[], now)
        .await
        .unwrap();
    assert_eq!(resolved.descriptor.sequence(), 2,
        "a reader must obtain the current signed descriptor before Wallet/release, even when sequence 1 still resolves the same epoch");
    assert!(high_water
        .admits(
            resolved.descriptor.pool().issuer().as_bytes(),
            resolved.descriptor.sequence()
        )
        .unwrap());
    assert!(served.describe_calls.load(Ordering::SeqCst) > 0);
    assert_eq!(known_pools(&reader).unwrap()[0].sequence, 2);
    assert!(
        !high_water
            .admits(current.pool().issuer().as_bytes(), 1)
            .unwrap(),
        "refresh must preserve node rollback protection"
    );
    crate::protected_content_runtime::tests::assert_same_epoch_custody_wrapper_boundary_for_test(
        &resolved.signed,
        &envelope,
        now,
    )
    .await;
}

fn same_epoch_real_envelope(
    bundle: &elastos_protected_content_contracts::PoolEpochBundleV1,
    encrypted: EncryptedContentIdentityV1,
    now: u64,
) -> elastos_protected_content_contracts::CustodyEnvelopeV1 {
    use elastos_protected_content_contracts::test_fixtures::pool_authority;
    let committee = elastos_protected_content_contracts::validate_custody_epoch_against_pool_at(
        pool_authority(),
        bundle
            .signed_committee_authorization()
            .authorization_identity()
            .unwrap(),
        bundle.signed_pool(),
        bundle.signed_epoch(),
        bundle.signed_committee_authorization(),
        now,
    )
    .unwrap();
    elastos_protected_content_custody::provision_custody_envelope(
        encrypted,
        &elastos_protected_content_custody::ContentEncryptionKeyV1::generate().unwrap(),
        &committee,
    )
    .unwrap()
}

/// Positive fixture/boundary check: actual custody child processes must
/// accept the unrelated reader when it already has current sequence 2.
#[tokio::test]
async fn live_same_epoch_real_custody_wrappers_accept_current_descriptor_without_peer_grants() {
    let now = crate::auth::now_ts();
    let bundle = pool_bundle(xwing, now);
    let encrypted = EncryptedContentIdentityV1::new(Digest32::new([0x2b; 32]), 4096).unwrap();
    let envelope = same_epoch_real_envelope(&bundle, encrypted, now);
    let descriptor = pool_descriptor_with(
        &bundle,
        2,
        ServePolicyV1::DEFAULT,
        None,
        runtime_issuer(0x43),
        now,
    )
    .into();
    crate::protected_content_runtime::tests::assert_same_epoch_custody_wrapper_boundary_for_test(
        &descriptor,
        &envelope,
        now,
    )
    .await;
}

/// An updated descriptor can carry both release-authorized epochs. The old
/// mint must resolve with its own envelope and the current descriptor sequence
/// even after the known-pool entry is replaced.
#[tokio::test]
async fn original_epoch_release_survives_learning_a_signed_successor() {
    let now = crate::auth::now_ts();
    let (_temp, reader) = data_dir();
    let original = pool_bundle(xwing, now);
    let successor = pool_bundle(|seed| xwing(seed + 8), now);
    assert_ne!(
        original.epoch_identity().unwrap(),
        successor.epoch_identity().unwrap(),
        "the new node custody keys must produce a different epoch"
    );
    let original_descriptor = pool_descriptor_with(
        &original,
        1,
        ServePolicyV1::DEFAULT,
        None,
        runtime_issuer(0x43),
        now,
    );
    let current = sign_successor_for_test(
        &original_descriptor,
        successor.clone(),
        original_descriptor.statement().members().to_vec(),
    );
    let encrypted = EncryptedContentIdentityV1::new(Digest32::new([0x31; 32]), 4096).unwrap();
    let envelope = same_epoch_real_envelope(&original, encrypted, now);
    let original_item = envelope.key_envelope_identity().unwrap();
    let successor_item = key_envelope_for(&successor, original_item.encrypted_content());
    let address = address_for(*current.pool());
    let transport = FakeTransport::describing(&[original_descriptor.into(), current.clone()]);
    let client = PoolSessionClient::new(&transport);
    let registry = Arc::new(ProviderRegistry::new());

    let write = crate::custody_consent::lock_custody_writes().await;
    let first = add_known_pool_with(&write, &reader, &client, &address, now)
        .await
        .unwrap();
    drop(write);
    assert_eq!(first.sequence, 1);
    let cached = crate::protected_content_runtime::runtime_custody_pool_for_key_envelope_cached;
    assert_eq!(
        cached(&reader, &original_item, now).unwrap().epoch,
        original
    );
    assert!(cached(&reader, &successor_item, now).is_err());

    let write = crate::custody_consent::lock_custody_writes().await;
    let updated = add_known_pool_with(&write, &reader, &client, &address, now)
        .await
        .unwrap();
    drop(write);
    assert_eq!(updated.sequence, 2);
    assert_eq!(known_pools(&reader).unwrap(), vec![updated]);
    assert_eq!(
        cached(&reader, &successor_item, now).unwrap().epoch,
        successor
    );

    let resolved = crate::protected_content_runtime::runtime_custody_pool_for_key_envelope(
        &reader,
        registry,
        &original_item,
        now,
    )
    .await
    .unwrap();
    assert_eq!(resolved.signed, current);
    assert_eq!(resolved.epoch, original);
    crate::protected_content_runtime::tests::assert_same_epoch_custody_wrapper_boundary_for_test(
        &resolved.signed,
        &envelope,
        now,
    )
    .await;
}

#[tokio::test]
async fn live_same_epoch_refresh_refuses_wrong_authority_rollback_and_new_epoch() {
    use elastos_protected_content_contracts::test_fixtures::{
        pool_bundle_signed_by, pool_bundle_with, pool_descriptor_routed,
    };
    let (_temp, reader) = data_dir();
    let bundle = pool_bundle(xwing, NOW);
    let current: SignedPoolDescriptorAnyV1 = pool_descriptor_with(
        &bundle,
        2,
        ServePolicyV1::DEFAULT,
        None,
        runtime_issuer(0x43),
        NOW,
    )
    .into();
    let item = key_envelope_for(
        &bundle,
        &EncryptedContentIdentityV1::new(Digest32::new([0x2b; 32]), 4096).unwrap(),
    );
    let write = crate::custody_consent::lock_custody_writes().await;
    keep_known_pool_for_test(
        &write,
        &reader,
        &address_for(*current.pool()),
        &current,
        NOW,
    )
    .unwrap();
    drop(write);
    let wrong_bundle = pool_bundle_signed_by(xwing, NOW, None, None, 0x72);
    let wrong: SignedPoolDescriptorAnyV1 =
        pool_descriptor_routed(&wrong_bundle, 3, NOW, 0x72, &|seed| {
            format!("did:key:z6MkOtherPool{seed}")
        })
        .into();
    let rollback: SignedPoolDescriptorAnyV1 = pool_descriptor_with(
        &bundle,
        1,
        ServePolicyV1::DEFAULT,
        None,
        runtime_issuer(0x43),
        NOW,
    )
    .into();
    let new_epoch_bundle = pool_bundle_with(xwing, NOW, Some((NOW - 9, NOW + 86_400)), None);
    let new_epoch: SignedPoolDescriptorAnyV1 = pool_descriptor_with(
        &new_epoch_bundle,
        3,
        ServePolicyV1::DEFAULT,
        None,
        runtime_issuer(0x43),
        NOW,
    )
    .into();
    for (name, supplied) in [
        ("wrong authority", wrong),
        ("rollback", rollback),
        ("new epoch", new_epoch),
    ] {
        assert!(
            supplied.verify(NOW).is_ok(),
            "{name} fixture must be signed and current"
        );
        let transport = FakeTransport::describing(&[
            supplied.clone(),
            supplied.clone(),
            supplied.clone(),
            supplied,
        ]);
        let entries = load_known_pools(&reader).unwrap().pools;
        let replaced = refresh_known_pool_entries(
            &reader,
            &PoolSessionClient::new(&transport),
            entries,
            Some(&item),
            NOW,
        )
        .await
        .unwrap();
        assert_eq!(
            replaced, 0,
            "{name} must not replace the item's verified descriptor"
        );
        assert_eq!(
            known_pool_descriptors(&reader),
            vec![current.clone()],
            "{name}"
        );
        assert!(
            !transport.calls.lock().unwrap().is_empty(),
            "{name} exercised the response boundary"
        );
    }
}

struct SilentDescriptorCarrier(std::sync::atomic::AtomicUsize);

#[async_trait::async_trait]
impl elastos_runtime::provider::ProviderCarrierInvoker for SilentDescriptorCarrier {
    async fn invoke_carrier_provider(
        &self,
        _: &ProviderCarrierRoute,
        _: &ProviderInvocation,
        _: Value,
    ) -> Result<Value, ProviderError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        std::future::pending().await
    }
}

#[tokio::test(start_paused = true)]
async fn live_same_epoch_refresh_has_one_budget_and_keeps_offline_cache() {
    let now = crate::auth::now_ts();
    let (_temp, reader) = data_dir();
    let bundle = pool_bundle(xwing, now);
    let kept: SignedPoolDescriptorAnyV1 = pool_descriptor_with(
        &bundle,
        1,
        ServePolicyV1::DEFAULT,
        None,
        runtime_issuer(0x43),
        now,
    )
    .into();
    let item = key_envelope_for(
        &bundle,
        &EncryptedContentIdentityV1::new(Digest32::new([0x2b; 32]), 4096).unwrap(),
    );
    let write = crate::custody_consent::lock_custody_writes().await;
    keep_known_pool_for_test(&write, &reader, &address_for(*kept.pool()), &kept, now).unwrap();
    drop(write);
    let silent = Arc::new(SilentDescriptorCarrier(Default::default()));
    let registry = Arc::new(ProviderRegistry::new());
    registry.set_carrier_invoker(silent.clone()).await;
    let started = tokio::time::Instant::now();
    let resolved = home_pool_resolver(&reader, registry)
        .resolve(&item, &[], now)
        .await
        .unwrap();
    assert_eq!(resolved.signed, kept);
    assert_eq!(known_pools(&reader).unwrap()[0].sequence, 1);
    let silent_calls = silent.0.load(Ordering::SeqCst);
    assert!(
        (1..=3).contains(&silent_calls),
        "all pool peers share one aggregate budget without multiplying waits (calls={silent_calls})"
    );
    assert_eq!(
        started.elapsed(),
        std::time::Duration::from_millis(POOL_CONNECT_TIMEOUT_MS + POOL_RELEASE_REPLY_WAIT_MS)
    );
}

#[tokio::test(start_paused = true)]
async fn concurrent_refresh_returns_immediately_when_quorum_confirms_and_one_member_is_offline() {
    struct PartialPoolTransport {
        bootstrap: String,
        desc: SignedPoolDescriptorAnyV1,
    }
    #[async_trait::async_trait]
    impl PoolSessionTransport for PartialPoolTransport {
        async fn call(
            &self,
            route: &PoolMemberRouteV2,
            _op: &'static str,
            _class: PoolCallClass,
            _body: Value,
        ) -> Result<Value, PoolTransportError> {
            if route.peer_did() == self.bootstrap {
                tokio::time::sleep(std::time::Duration::from_secs(20)).await;
                return Err(PoolTransportError::Unreachable);
            }
            Ok(serde_json::json!({
                "status": "ok",
                "descriptor_b64": base64::engine::general_purpose::STANDARD.encode(self.desc.canonical_bytes().unwrap()),
            }))
        }
    }
    let now = crate::auth::now_ts();
    let bundle = pool_bundle(xwing, now);
    let (kept, addr) = sign_v3_window_routed(bundle.clone(), 1, now - 60, now + 86_400);
    let item = key_envelope_for(
        &bundle,
        &EncryptedContentIdentityV1::new(Digest32::new([0x31; 32]), 4096).unwrap(),
    );
    let parsed = crate::custody_pool_descriptor::parse_pool_address(&addr).unwrap();
    let bootstrap = PoolMemberRouteV2::new(parsed.peer_did().to_string()).unwrap();
    let transport = PartialPoolTransport {
        bootstrap: parsed.peer_did().to_string(),
        desc: kept.clone(),
    };
    let started = tokio::time::Instant::now();
    let answer = refreshed_descriptor(
        &PoolSessionClient::new(transport),
        &kept,
        Some(bootstrap),
        Some(&item),
        now,
    )
    .await;
    assert_eq!(answer, None);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(1),
        "quorum confirmation should return immediately without waiting for offline bootstrap, elapsed={:?}",
        started.elapsed()
    );
}

#[tokio::test(start_paused = true)]
async fn concurrent_refresh_picks_up_newer_sequence_when_bootstrap_is_offline() {
    struct NewerMemberTransport {
        bootstrap: String,
        newer_peer: String,
        current: SignedPoolDescriptorAnyV1,
        newer: SignedPoolDescriptorAnyV1,
    }
    #[async_trait::async_trait]
    impl PoolSessionTransport for NewerMemberTransport {
        async fn call(
            &self,
            route: &PoolMemberRouteV2,
            _op: &'static str,
            _class: PoolCallClass,
            _body: Value,
        ) -> Result<Value, PoolTransportError> {
            if route.peer_did() == self.bootstrap {
                tokio::time::sleep(std::time::Duration::from_secs(20)).await;
                return Err(PoolTransportError::Unreachable);
            }
            let chosen = if route.peer_did() == self.newer_peer {
                &self.newer
            } else {
                &self.current
            };
            Ok(serde_json::json!({
                "status": "ok",
                "descriptor_b64": base64::engine::general_purpose::STANDARD.encode(chosen.canonical_bytes().unwrap()),
            }))
        }
    }
    let now = crate::auth::now_ts();
    let bundle = pool_bundle(xwing, now);
    let (kept, addr) = sign_v3_window_routed(bundle.clone(), 1, now - 60, now + 86_400);
    let (newer, _) = sign_v3_window_routed(bundle.clone(), 2, now, now + 86_400);
    let item = key_envelope_for(
        &bundle,
        &EncryptedContentIdentityV1::new(Digest32::new([0x32; 32]), 4096).unwrap(),
    );
    let parsed = crate::custody_pool_descriptor::parse_pool_address(&addr).unwrap();
    let bootstrap = PoolMemberRouteV2::new(parsed.peer_did().to_string()).unwrap();
    let newer_peer = kept.verify(now).unwrap().members()[1]
        .route()
        .peer_did()
        .to_string();
    let transport = NewerMemberTransport {
        bootstrap: parsed.peer_did().to_string(),
        newer_peer,
        current: kept.clone(),
        newer: newer.clone(),
    };
    let started = tokio::time::Instant::now();
    let answer = refreshed_descriptor(
        &PoolSessionClient::new(transport),
        &kept,
        Some(bootstrap),
        Some(&item),
        now,
    )
    .await;
    assert_eq!(answer, Some(newer));
    assert!(
        started.elapsed() < std::time::Duration::from_secs(1),
        "newer descriptor from healthy member should return immediately, elapsed={:?}",
        started.elapsed()
    );
}

fn sign_v3_window_routed(
    bundle: elastos_protected_content_contracts::PoolEpochBundleV1,
    sequence: u64,
    issued_at: u64,
    expires_at: u64,
) -> (SignedPoolDescriptorAnyV1, String) {
    use ed25519_dalek::Signer as _;
    use elastos_protected_content_contracts::test_fixtures::POOL_AUTHORITY_SEED;
    use elastos_protected_content_contracts::{PoolDescriptorStatementV3, SignedPoolDescriptorV3};

    let member_did = |seed: u8| {
        crate::carrier::public_key_to_did(&iroh::SecretKey::from_bytes(&[0x90 + seed; 32]).public())
            .unwrap()
    };
    let base = pool_descriptor_routed(
        &bundle,
        sequence,
        issued_at,
        POOL_AUTHORITY_SEED,
        &member_did,
    );
    let bootstrap_did = base.statement().members()[0].route().peer_did().to_string();
    let statement = PoolDescriptorStatementV3::new(
        *base.statement().pool(),
        sequence,
        base.statement().epochs().to_vec(),
        base.statement().members().to_vec(),
        *base.statement().serve_policy(),
        base.statement().mint_policy().clone(),
        issued_at,
        expires_at,
        base.statement().trust_mode(),
    )
    .unwrap();
    let signature = signing_key(POOL_AUTHORITY_SEED)
        .sign(&statement.canonical_bytes().unwrap())
        .to_bytes()
        .to_vec();
    let signed = SignedPoolDescriptorV3::new(statement, signature)
        .unwrap()
        .into();
    let route = PoolMemberRouteV2::new(bootstrap_did).unwrap();
    let addr = crate::custody_pool_descriptor::encode_pool_address(
        &PoolAddressV2::new(*base.statement().pool(), route).unwrap(),
    )
    .unwrap();
    (signed, addr)
}

#[tokio::test]
async fn expired_known_pool_renews_on_first_open_and_fails_closed_when_unreachable() {
    let now = crate::auth::now_ts();
    let issued = now.saturating_sub(30 * 86_400);
    let bundle = pool_bundle_with(xwing, issued, Some((issued, now + 86_400)), None);
    let item = key_envelope_for(
        &bundle,
        &EncryptedContentIdentityV1::new(Digest32::new([0x2d; 32]), 4096).unwrap(),
    );
    let (expired, addr) = sign_v3_window_routed(bundle.clone(), 1, issued, now - 60);
    let (renewed, _) = sign_v3_window_routed(bundle, 2, now, now + 7 * 86_400);
    assert!(expired.verify(now).is_err());
    assert!(renewed.verify(now).is_ok());

    let (_temp_reader, reader) = data_dir();
    let write = crate::custody_consent::lock_custody_writes().await;
    keep_known_pool_for_test(&write, &reader, &addr, &expired, issued).unwrap();
    drop(write);
    assert!(has_expired_known_pool(&reader, now));

    // Unreachable pool must fail closed when attempting first open.
    let (_temp_offline, _offline_dir) = data_dir();
    let silent = Arc::new(SilentDescriptorCarrier(Default::default()));
    let offline_reg = Arc::new(ProviderRegistry::new());
    offline_reg.set_carrier_invoker(silent).await;
    let short_budget_err = tokio::time::timeout(
        std::time::Duration::from_millis(200),
        home_pool_resolver(&reader, offline_reg).resolve(&item, &[], now),
    )
    .await;
    if let Ok(resolved) = short_budget_err {
        assert!(
            resolved.is_err(),
            "expired unreachable pool must fail closed"
        );
    }

    // Reachable pool renews on the first open without failing first.
    let (_temp_owner, owner) = data_dir();
    let (registry, served) = serving_descriptor(owner, renewed.clone()).await;
    let resolved = home_pool_resolver(&reader, registry)
        .resolve(&item, &[], now)
        .await
        .expect("first open after lapse must renew and resolve on the first try");
    assert_eq!(resolved.signed, renewed);
    assert!(!has_expired_known_pool(&reader, now));
    assert!(served.describe_calls.load(Ordering::SeqCst) >= 1);
}

#[tokio::test]
async fn expired_known_pool_renews_via_helpers_and_cooldown_bounds_creator_wait() {
    let now = crate::auth::now_ts();
    let issued = now.saturating_sub(30 * 86_400);
    let bundle = pool_bundle_with(xwing, issued, Some((issued, now + 86_400)), None);
    let item = key_envelope_for(
        &bundle,
        &EncryptedContentIdentityV1::new(Digest32::new([0x2e; 32]), 4096).unwrap(),
    );
    let (expired, addr) = sign_v3_window_routed(bundle.clone(), 1, issued, now - 60);
    let (renewed, _) = sign_v3_window_routed(bundle, 2, now, now + 7 * 86_400);

    let (_temp_reader, reader) = data_dir();
    let write = crate::custody_consent::lock_custody_writes().await;
    keep_known_pool_for_test(&write, &reader, &addr, &expired, issued).unwrap();
    drop(write);

    // Expired cached descriptor cannot resolve Buy or Mint until renewed.
    assert!(
        crate::protected_content_runtime::runtime_custody_pool_for_key_envelope_cached(
            &reader, &item, now,
        )
        .is_err()
    );

    // Unreachable cooldown renewal bounds wait well below 20s and suppresses immediate retry.
    let silent = Arc::new(SilentDescriptorCarrier(Default::default()));
    let offline_reg = Arc::new(ProviderRegistry::new());
    offline_reg.set_carrier_invoker(silent.clone()).await;
    let started = std::time::Instant::now();
    let renewed_count = renew_expired_known_pools_with_cooldown(
        &reader,
        Arc::clone(&offline_reg),
        now,
        std::time::Duration::from_millis(80),
        60,
    )
    .await;
    assert_eq!(renewed_count, 0);
    assert!(started.elapsed() < std::time::Duration::from_secs(1));
    let first_calls = silent.0.load(Ordering::SeqCst);
    assert!(
        (1..=3).contains(&first_calls),
        "unexpected fan-out count: {first_calls}"
    );

    let second = renew_expired_known_pools_with_cooldown(
        &reader,
        offline_reg,
        now + 10,
        std::time::Duration::from_millis(80),
        60,
    )
    .await;
    assert_eq!(second, 0);
    assert_eq!(
        silent.0.load(Ordering::SeqCst),
        first_calls,
        "cooldown must avoid hitting unreachable peer again on every Creator load"
    );

    // Reachable renewal refreshes the stored descriptor so Mint & cached Buy routes succeed.
    let (_temp_owner, owner) = data_dir();
    let (registry, _) = serving_descriptor(owner, renewed.clone()).await;
    assert_eq!(
        renew_expired_known_pools(&reader, registry.clone(), now).await,
        1
    );
    assert!(!has_expired_known_pool(&reader, now));
    assert_eq!(
        crate::protected_content_runtime::runtime_custody_pool_for_key_envelope_cached(
            &reader, &item, now,
        )
        .unwrap()
        .signed,
        renewed
    );
    let mint_pool = crate::protected_content_runtime::load_runtime_custody_mint_pool(
        &reader, registry, None, None,
    )
    .expect("mint pool selection must succeed once renewed");
    assert_eq!(
        mint_pool.used.as_ref().map(|d| d.sequence()),
        Some(renewed.sequence())
    );
}

fn item_envelope(now: u64) -> KeyEnvelopeIdentityV1 {
    key_envelope_for(
        &pool_bundle(xwing, now),
        &EncryptedContentIdentityV1::new(Digest32::new([0x2b; 32]), 4096).unwrap(),
    )
}

#[tokio::test]
async fn resolved_store_caps_and_evicts_lru() {
    use elastos_protected_content_contracts::test_fixtures::{
        pool_bundle_signed_by, pool_descriptor_signed_by,
    };
    let (_dir, dir) = data_dir();
    let write = crate::custody_consent::lock_custody_writes().await;
    let pools: Vec<SignedPoolDescriptorAnyV1> = (0..=MAX_RESOLVED_POOLS)
        .map(|i| {
            pool_descriptor_signed_by(
                &pool_bundle_signed_by(xwing, NOW, None, None, i as u8),
                1,
                NOW,
                i as u8,
            )
            .into()
        })
        .collect();
    for d in &pools[..MAX_RESOLVED_POOLS] {
        remember_resolved_pool(&write, &dir, d, NOW).unwrap();
    }
    touch_resolved_pool(&write, &dir, pools[0].pool(), NOW + 1).unwrap();
    remember_resolved_pool(&write, &dir, pools.last().unwrap(), NOW + 2).unwrap();
    let kept = resolved_pool_descriptors(&dir);
    assert_eq!(kept.len(), 64);
    assert!(kept.contains(&pools[0]));
    assert!(!kept.contains(&pools[1]));
    assert!(kept.contains(pools.last().unwrap()));
}

#[tokio::test]
async fn resolved_store_refuses_fork_at_same_sequence() {
    let (_dir, dir) = data_dir();
    let write = crate::custody_consent::lock_custody_writes().await;
    let fork = pool_descriptor_with(
        &pool_bundle(xwing, NOW),
        1,
        ServePolicyV1 {
            max_servers_per_session: 2,
            ..ServePolicyV1::DEFAULT
        },
        None,
        runtime_issuer(0x43),
        NOW,
    )
    .into();
    remember_resolved_pool(&write, &dir, &descriptor(1), NOW).unwrap();
    assert!(remember_resolved_pool(&write, &dir, &fork, NOW).is_err());
    remember_resolved_pool(&write, &dir, &descriptor(2), NOW).unwrap();
    assert!(remember_resolved_pool(&write, &dir, &descriptor(1), NOW).is_err());
    assert_eq!(resolved_pool_descriptors(&dir), vec![descriptor(2)]);
}

#[tokio::test]
async fn resolved_pools_never_enter_known_pools() {
    let (_dir, dir) = data_dir();
    remember_resolved_pool(
        &crate::custody_consent::lock_custody_writes().await,
        &dir,
        &descriptor(1),
        NOW,
    )
    .unwrap();
    assert!(load_known_pools(&dir).unwrap().pools.is_empty());
}

#[tokio::test]
async fn mint_never_offers_a_resolved_pool() {
    let (_dir, dir) = data_dir();
    let now = crate::auth::now_ts();
    let d = pool_descriptor_with(
        &pool_bundle(xwing, now),
        1,
        ServePolicyV1::DEFAULT,
        None,
        runtime_issuer(0x43),
        now,
    )
    .into();
    remember_resolved_pool(
        &crate::custody_consent::lock_custody_writes().await,
        &dir,
        &d,
        now,
    )
    .unwrap();
    assert!(crate::protected_content_runtime::runtime_custody_mint_pool_choices(&dir).is_empty());
}

#[tokio::test]
async fn resolver_finds_item_in_resolved_pool() {
    let (_dir, dir) = data_dir();
    let now = crate::auth::now_ts();
    let d = pool_descriptor_with(
        &pool_bundle(xwing, now),
        1,
        ServePolicyV1::DEFAULT,
        None,
        runtime_issuer(0x43),
        now,
    )
    .into();
    remember_resolved_pool(
        &crate::custody_consent::lock_custody_writes().await,
        &dir,
        &d,
        now,
    )
    .unwrap();
    let found = home_pool_resolver(&dir, Arc::new(ProviderRegistry::new()))
        .resolve_for_release(&item_envelope(now), &[], now)
        .await
        .unwrap();
    assert_eq!(found.source, "resolved");
}

struct Holders(bool);
#[async_trait::async_trait]
impl ItemHolderLookup for Holders {
    async fn holders(&self, cid: &str, max: usize) -> Vec<String> {
        assert!(self.0);
        assert_eq!(cid, "metadata");
        assert_eq!(max, 4);
        vec![BOOTSTRAP_DID.into()]
    }
}
async fn discover_test(
    dir: &Path,
    transport: &FakeTransport,
    fallback: bool,
) -> Result<SignedPoolDescriptorAnyV1, PoolUnresolved> {
    let key = item_envelope(NOW);
    let share = elastos_protected_content_contracts::test_fixtures::pool_mint_share(
        pool_did(),
        &key,
        elastos_protected_content_contracts::ContentAccessIdV1::new([3; 16]).unwrap(),
        0x43,
    )
    .into();
    discover_item_pool(
        dir,
        &PoolSessionClient::new(transport),
        &Holders(fallback),
        &share,
        &key,
        "metadata",
        NOW,
    )
    .await
}
#[tokio::test]
async fn discovers_pool_via_minter() {
    let (_dir, dir) = data_dir();
    let t = FakeTransport::describing(&[descriptor(1)]);
    assert_eq!(discover_test(&dir, &t, false).await.unwrap(), descriptor(1));
    let minter = iroh::PublicKey::from_bytes(runtime_issuer(0x43).as_bytes()).unwrap();
    assert_eq!(
        t.calls.lock().unwrap()[0].0.peer_did(),
        crate::carrier::public_key_to_did(&minter).unwrap()
    );
}

#[tokio::test]
async fn falls_back_to_holder_when_minter_offline() {
    let (_dir, dir) = data_dir();
    let t = FakeTransport::describing(&[descriptor(1)]);
    t.answers
        .lock()
        .unwrap()
        .push_front(Err(PoolTransportError::Unreachable));
    assert_eq!(discover_test(&dir, &t, true).await.unwrap(), descriptor(1));
    assert_eq!(t.calls.lock().unwrap()[1].0.peer_did(), BOOTSTRAP_DID);
}

#[tokio::test]
async fn rejects_minter_answer_for_another_pool_then_tries_holder() {
    let (_dir, dir) = data_dir();
    let wrong = elastos_protected_content_contracts::test_fixtures::pool_descriptor_signed_by(
        &elastos_protected_content_contracts::test_fixtures::pool_bundle_signed_by(
            xwing, NOW, None, None, 0x72,
        ),
        1,
        NOW,
        0x72,
    )
    .into();
    let t = FakeTransport::describing(&[wrong, descriptor(1)]);
    assert_eq!(discover_test(&dir, &t, true).await.unwrap(), descriptor(1));
    assert_eq!(t.calls.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn rejects_pool_without_the_items_epoch() {
    let (_dir, dir) = data_dir();
    let wrong = pool_descriptor_with(
        &pool_bundle(|s| xwing(s + 8), NOW),
        1,
        ServePolicyV1::DEFAULT,
        None,
        runtime_issuer(0x43),
        NOW,
    )
    .into();
    let t = FakeTransport::describing(&[wrong]);
    assert!(discover_test(&dir, &t, true).await.is_err());
    assert_eq!(t.calls.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn refuses_an_expired_descriptor_from_the_network() {
    let (_dir, dir) = data_dir();
    let (expired, _) = sign_v3_window_routed(pool_bundle(xwing, NOW), 1, NOW - 120, NOW - 60);
    // The only thing wrong with it is its age: a kept copy would still serve.
    assert_eq!(expired.pool(), descriptor(1).pool());
    assert!(expired.verify(NOW).is_err());
    let key = item_envelope(NOW);
    assert!(expired
        .verify_for_release_continuity(NOW)
        .is_ok_and(|v| v.admits_new_release().is_ok() && v.epoch_for(&key).is_some()));
    let t = FakeTransport::describing(&[expired.clone(), expired]);
    assert!(discover_test(&dir, &t, true).await.is_err());
    assert_eq!(
        t.calls.lock().unwrap().len(),
        2,
        "minter and holder both asked"
    );
}

#[tokio::test(start_paused = true)]
async fn unresolved_when_no_route_answers_within_budget() {
    let (_dir, dir) = data_dir();
    let t = FakeTransport {
        hang: true,
        ..Default::default()
    };
    let start = tokio::time::Instant::now();
    assert!(discover_test(&dir, &t, true).await.is_err());
    assert!(
        start.elapsed()
            <= Duration::from_millis(POOL_CONNECT_TIMEOUT_MS + POOL_RELEASE_REPLY_WAIT_MS + 10)
    );
    assert_eq!(t.calls.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn local_pool_needs_no_network() {
    let (_dir, dir) = data_dir();
    let t = FakeTransport::default();
    remember_resolved_pool(
        &crate::custody_consent::lock_custody_writes().await,
        &dir,
        &descriptor(1),
        NOW,
    )
    .unwrap();
    assert_eq!(discover_test(&dir, &t, false).await.unwrap(), descriptor(1));
    assert!(t.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn resolved_pool_refresh_follows_epoch_rollover() {
    let now = crate::auth::now_ts();
    let (_home, dir) = data_dir();
    let first = pool_descriptor_with(
        &pool_bundle(xwing, now),
        1,
        ServePolicyV1::DEFAULT,
        None,
        runtime_issuer(0x43),
        now,
    );
    let next = pool_bundle(|seed| xwing(seed + 8), now);
    let current =
        sign_successor_for_test(&first, next.clone(), first.statement().members().to_vec());
    remember_resolved_pool(
        &crate::custody_consent::lock_custody_writes().await,
        &dir,
        &first.into(),
        now,
    )
    .unwrap();
    let (_remote, owner) = data_dir();
    let (registry, _) = serving_descriptor(owner, current.clone()).await;
    let key = key_envelope_for(&next, item_envelope(now).encrypted_content());
    let resolved = home_pool_resolver(&dir, registry)
        .resolve_for_release(&key, &[], now)
        .await
        .unwrap();
    assert_eq!(resolved.signed, current);
    assert_eq!(resolved_pool_descriptors(&dir), vec![current]);
    assert!(known_pool_descriptors(&dir).is_empty());
}

#[tokio::test]
async fn require_pool_supports_local_provider_v1_refuses_mixed_rc4_pool() {
    struct CapTransport {
        descriptor: SignedPoolDescriptorAnyV1,
        replies: Mutex<Vec<Result<bool, PoolTransportError>>>,
    }
    #[async_trait::async_trait]
    impl PoolSessionTransport for &CapTransport {
        async fn call(
            &self,
            _route: &PoolMemberRouteV2,
            _op: &'static str,
            _class: PoolCallClass,
            _body: Value,
        ) -> Result<Value, PoolTransportError> {
            let next = self
                .replies
                .lock()
                .unwrap()
                .pop()
                .unwrap_or(Err(PoolTransportError::Unreachable))?;
            Ok(serde_json::json!({
                "descriptor_b64": base64::engine::general_purpose::STANDARD
                    .encode(self.descriptor.canonical_bytes().unwrap()),
                "supports_local_provider_v1": next,
            }))
        }
    }

    let now = crate::auth::now_ts();
    let bundle = pool_bundle(xwing, now);
    let (desc, _) = sign_v3_window_routed(bundle.clone(), 1, now - 60, now + 86_400);
    let key = key_envelope_for(&bundle, item_envelope(now).encrypted_content());
    let desc_any: SignedPoolDescriptorAnyV1 = desc;

    // 2x RC5 + 1x RC4 (missing / false supports_local_provider_v1) -> fail closed.
    let mixed = CapTransport {
        descriptor: desc_any.clone(),
        replies: Mutex::new(vec![Ok(false), Ok(true), Ok(true)]),
    };
    let client = PoolSessionClient::new(&mixed);
    let error = require_pool_supports_local_provider_v1_with(&client, &desc_any, &key, now)
        .await
        .expect_err("mixed-version pool must fail closed without silent V2 downgrade");
    let refused = error
        .downcast_ref::<crate::protected_content_runtime::RuntimeCustodyMintPoolNodeRefused>()
        .expect("must downcast to RuntimeCustodyMintPoolNodeRefused");
    assert_eq!(refused.as_json()["code"], "pool_upgrade_required");
    assert!(refused.as_json().get("action").is_none());
    assert!(
        refused
            .to_string()
            .contains("upgrading to 2.1 before publishing new local-first items"),
        "{refused}"
    );

    // 3x RC5 -> Ok(()).
    let all_rc5 = CapTransport {
        descriptor: desc_any.clone(),
        replies: Mutex::new(vec![Ok(true), Ok(true), Ok(true)]),
    };
    let client = PoolSessionClient::new(&all_rc5);
    require_pool_supports_local_provider_v1_with(&client, &desc_any, &key, now)
        .await
        .unwrap();

    // 2x RC5 + 1x offline -> Ok(()).
    let one_offline = CapTransport {
        descriptor: desc_any.clone(),
        replies: Mutex::new(vec![
            Err(PoolTransportError::Unreachable),
            Ok(true),
            Ok(true),
        ]),
    };
    let client = PoolSessionClient::new(&one_offline);
    require_pool_supports_local_provider_v1_with(&client, &desc_any, &key, now)
        .await
        .unwrap();
}

#[tokio::test]
async fn discover_item_pool_for_buy_learns_matching_pool_without_prior_connect() {
    let (_dir, data_dir) = data_dir();
    assert!(known_pools(&data_dir).unwrap().is_empty());
    let desc = descriptor(1);
    let addr = address_for(*desc.pool());
    let enc = EncryptedContentIdentityV1::new(Digest32::new([0x33; 32]), 100).unwrap();
    let matching_key = key_envelope_for(&pool_bundle(xwing, NOW), &enc);
    let transport = FakeTransport::describing(std::slice::from_ref(&desc));
    let client = PoolSessionClient::new(&transport);
    let found = discover_item_pool_for_buy_with(&data_dir, &client, &addr, &matching_key, NOW)
        .await
        .unwrap();
    assert!(found);
    // Read-only discovery must not mutate user's connected `known_pools`; it
    // caches only the verified descriptor in `resolved_pool_descriptors`.
    assert!(known_pools(&data_dir).unwrap().is_empty());
    assert_eq!(resolved_pool_descriptors(&data_dir).len(), 1);
    let foreign_key = key_envelope_for(&pool_bundle(|seed| xwing(seed + 11), NOW), &enc);
    let foreign_transport = FakeTransport::describing(&[desc]);
    let foreign_client = PoolSessionClient::new(&foreign_transport);
    let foreign =
        discover_item_pool_for_buy_with(&data_dir, &foreign_client, &addr, &foreign_key, NOW)
            .await
            .unwrap();
    assert!(!foreign);
}
