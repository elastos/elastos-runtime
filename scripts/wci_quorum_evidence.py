"""Read the installed Runtime's v8 quorum journal and check the three Home stores."""
import base64
import contextlib
import hashlib
import http.client
import io
import json
import re
from pathlib import Path
import struct
import sys
import time

HEX_ID = re.compile(r'[0-9a-f]{64}')
COPY = struct.Struct('>32s32s32sI32s32s32s')
MISSING = struct.Struct('>32s32s32sI32s')
JOURNAL_DOMAIN = b'elastos/protected-content/runtime-mint-journal/v8'
SHARE_DOMAIN = b'elastos/protected-content/node-share-store/state/v1'


def journal_proof(raw, mint):
    payload = raw[40:]
    assert raw[:8] == b'epc-mj08' and payload[:32].hex() == mint
    assert hashlib.sha256(JOURNAL_DOMAIN + payload).digest() == raw[8:40]
    tail = len(payload) - MISSING.size - 2 * COPY.size
    assert tail >= 32
    key, operation, share, size, content = MISSING.unpack_from(payload, tail)
    missing = dict(key=key.hex(), operation=operation.hex(), record=share.hex(), size=size)
    holders = {}
    for index in range(2):
        fields = COPY.unpack_from(payload, tail + MISSING.size + index * COPY.size)
        node, op, record, size, owner, ack, binding = fields
        assert all(any(field) for field in (node, op, record, owner, ack, binding)) and size > 0
        holders[node.hex()] = dict(record=record.hex(), size=size, ack=ack.hex(), binding=binding.hex())
    assert all(any(field) for field in (key, operation, share, content)) and missing['size'] > 0
    assert len(holders) == 2 and key.hex() not in holders
    assert len({row['ack'] for row in holders.values()}) == 2
    return dict(missing=missing, holders=holders, content_receipt=content.hex(),
                journal_sha256=hashlib.sha256(raw).hexdigest())


def wait_before_wallet(journal, prior, approval_ids, original_wallet, publish, timeout, full_pool=False):
    # Capture the journal first, then read Wallet. A late sample cannot pass.
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        paths = [p for p in journal.glob('*') if HEX_ID.fullmatch(p.name) and p.name not in prior]
        assert len(paths) <= 1, 'Creator started another mint attempt'
        if paths:
            path = paths[0]
            raw = path.read_bytes()
            proof = None
            if full_pool and raw.startswith(b'epc-mj06'):
                proof = full_pool_proof(raw, path.name)
            elif not full_pool and raw.startswith(b'epc-mj08'):
                proof = journal_proof(raw, path.name)
            if proof:
                assert approval_ids() == original_wallet, 'Quorum was not observed before Wallet'
                return path.name, proof
        assert approval_ids() == original_wallet, 'Wallet received a request before quorum evidence'
        if publish.done():
            publish.result()
            raise AssertionError('Publish finished before observing quorum')
        time.sleep(.005)
    raise TimeoutError('No pre-Wallet two-holder quorum journal observed')


def contract(raw, name, version='v1'):
    domain = f'elastos.protected-content.{name}/{version}\0'.encode()
    assert raw.startswith(domain), 'Unexpected custody contract'
    return raw[len(domain):]


def nested(raw):
    size = int.from_bytes(raw[:2], 'big')
    assert size and len(raw) >= size + 2, 'Incomplete nested custody contract'
    return raw[2:2 + size], raw[2 + size:]


def signed_contract(raw, name, issuer, verify, version='v1'):
    statement, rest = nested(contract(raw, name, version))
    signature, rest = nested(rest)
    assert len(signature) == 64 and not rest
    verify(issuer, statement, signature)
    return contract(statement, name + '-statement', version)


def retained_delivery(data_dir, cid, missing, holder_hash, signed_mint_hash, issuer, verify):
    """Read the exact signed ticket from its original holder while the recipient is offline."""
    path = data_dir / 'protected-content/custody-mint-handoffs.json'
    pending = json.loads(path.read_bytes())[missing['operation']]
    assert pending['cid'] == cid and pending['delivered'] is False
    ticket = base64.b64decode(pending['handoff'], validate=True)
    domain = ticket.partition(b'\0')[0]
    assert re.fullmatch(rb'elastos\.protected-content\.pool-mint-handoff/v[12]', domain)
    version = domain.rsplit(b'/', 1)[1].decode()
    fields = signed_contract(ticket, 'pool-mint-handoff', issuer, verify, version)
    mint, fields = nested(fields)
    record, fields = nested(fields)
    provision, fields = nested(fields)
    assert len(fields) == 48 and hashlib.sha256(fields[:32]).hexdigest() == holder_hash
    assert hashlib.sha256(mint).hexdigest() == signed_mint_hash
    assert len(record) == missing['size'] and hashlib.sha256(record).hexdigest() == missing['record']
    fields = signed_contract(provision, 'runtime-custody-provisioning', issuer, verify)
    assert fields[:32] == issuer
    identity, fields = nested(fields[32:])
    operation, times = nested(fields)
    assert len(times) == 16
    assert contract(identity, 'custody-node-provisioning-record-identity') == (
        bytes.fromhex(missing['record']) + missing['size'].to_bytes(4, 'big'))
    assert contract(operation, 'runtime-custody-provisioning-id').hex() == missing['operation']
    _, fields = nested(contract(record, 'custody-node-provisioning-record'))
    _, fields = nested(fields)
    assert fields[:32].hex() == missing['key']
    return hashlib.sha256(ticket).hexdigest(), hashlib.sha256(provision).hexdigest()


def enrolled_pool(data_dir, descriptor_hash, verify):
    """Bind the pool's issuer and active configuration to the observed enrolled descriptor."""
    state = data_dir / 'protected-content'
    composition = (state / 'custody-composition.json').read_bytes()
    authority = base64.b64decode(json.loads(composition)['expected_policy_authority_base64'], validate=True)
    assert len(authority) == 32
    config_hash = 'sha256:' + hashlib.sha256(composition).hexdigest()
    notice = json.loads((state / 'custody-pool-notices.json').read_bytes())
    members = json.loads((state / 'custody-pool-members.json').read_bytes())
    assert notice['fingerprint_full'] == members['config_sha256'] == config_hash
    saved = json.loads((state / 'custody-pool-descriptor.json').read_bytes())
    descriptor = base64.b64decode(saved['descriptor_base64'], validate=True)
    assert hashlib.sha256(descriptor).hexdigest() == descriptor_hash
    domain = descriptor.partition(b'\0')[0]
    assert re.fullmatch(rb'elastos\.protected-content\.pool-descriptor/v[123]', domain)
    version = domain.rsplit(b'/', 1)[1].decode()
    fields = signed_contract(descriptor, 'pool-descriptor', authority, verify, version)
    assert fields[:32] == authority, 'Signed descriptor names another pool issuer'
    return 'sha256:' + hashlib.sha256(authority).hexdigest(), config_hash


def check_mint_pool(record_path, signed_mint_hash, pool_fingerprint, issuer, verify):
    saved = json.loads(record_path.read_bytes())
    mint = base64.b64decode(saved['mint_share_base64'], validate=True)
    assert hashlib.sha256(mint).hexdigest() == signed_mint_hash
    domain = mint.partition(b'\0')[0]
    assert re.fullmatch(rb'elastos\.protected-content\.pool-mint-share/v[23]', domain)
    version = domain.rsplit(b'/', 1)[1].decode()
    fields = signed_contract(mint, 'pool-mint-share', issuer, verify, version)
    assert len(fields) >= 32 and 'sha256:' + hashlib.sha256(fields[:32]).hexdigest() == pool_fingerprint, (
        'Signed mint names a different custody pool')


def recipient_slot(data_dir, pool, config_hash, issuer, kid, key):
    pools = data_dir / 'protected-content/custody-served-pools.json'
    entry = json.loads(pools.read_bytes())['entries'][pool]
    assert entry['consent']['signing_key_fingerprint_full'] == pool
    assert entry['served_pool']['fingerprint_full'] == config_hash
    root = entry['root_path']
    assert re.fullmatch(r'inactive|pools/[0-9a-f]{64}', root)
    assert re.fullmatch(r'0x[0-9a-f]{32}', kid) and HEX_ID.fullmatch(key)
    slot = hashlib.sha256(b'elastos/protected-content/node-share-store/pool-slot/v1' +
                          issuer + bytes.fromhex(kid[2:]) + bytes.fromhex(key)).hexdigest()
    return data_dir / 'protected-content/custody-provider' / root / 'data/node-shares' / slot


def find_share(data_dir, expected, deliveries=None, slot=None):
    paths = (slot,) if slot is not None else data_dir.rglob('node-shares/*')
    for path in paths:
        if not HEX_ID.fullmatch(path.name) or not path.is_file():
            continue
        raw = path.read_bytes()
        magic = raw[:8]
        if magic not in (b'epc-ns01', b'epc-ns02', b'epc-ns03', b'epc-ns04'):
            continue
        if raw[8:40].hex() != expected['key'] or (deliveries is not None and magic != b'epc-ns04'):
            continue
        offset = 120 if magic == b'epc-ns01' else 124
        size = int.from_bytes(raw[80:84], 'big')
        record = raw[offset:offset + size]
        if size != expected['size'] or hashlib.sha256(record).hexdigest() != expected['record']:
            continue
        signed_len = int.from_bytes(raw[84:88], 'big')
        proof_len = int.from_bytes(raw[120:offset], 'big')
        assert size <= 1 << 20 and 0 < signed_len <= 8192
        if offset == 124:
            assert 0 < proof_len <= (8192 if magic == b'epc-ns02' else 65536)
        assert len(raw) == offset + size + signed_len + proof_len + 32
        assert raw[40:72].hex() == path.name
        assert hashlib.sha256(SHARE_DOMAIN + raw[:-32]).digest() == raw[-32:]
        if deliveries is not None:
            start = offset + size
            original = raw[start:start + signed_len]
            ticket = raw[start + signed_len:-32]
            assert deliveries.get(hashlib.sha256(ticket).hexdigest()) == hashlib.sha256(original).hexdigest(), (
                'Recipient store differs from the original signed delivery')
            statement, _ = nested(contract(original, 'runtime-custody-provisioning'))
            summary = (raw[40:72] + bytes.fromhex(expected['record']) + raw[80:84] +
                       bytes.fromhex(expected['operation']) + hashlib.sha256(statement).digest() +
                       raw[8:40] + raw[72:80])
            assert hashlib.sha256(b'elastos/protected-content/node-share-store/receipt/v1' + summary).digest() == raw[88:120]
        return hashlib.sha256(raw).hexdigest()
    return None


def charged_copy_bytes(data_dir, cid, owner=None, pool=None):
    path = data_dir / 'protected-content/custody-member-copies.json'
    if not path.is_file():
        return 0
    rows = json.loads(path.read_bytes())
    assert rows['schema'] == 'elastos.protected-content.custody-member-copies/v1'
    for row in rows['copies']:
        if row['cid'] != cid or type(row['bytes']) is not int or row['bytes'] <= 0:
            continue
        if owner is not None:
            if row['owner_did'] != owner or row['pool_fingerprint'] != pool:
                continue
            if row.get('prelisting', False) is not False:
                continue
        return row['bytes']
    return 0


def promoted_owner_charge(data_dir, cid, owner, pool):
    amount = charged_copy_bytes(data_dir, cid, owner, pool)
    expiries = data_dir / 'protected-content/custody-prelisting-expiries.json'
    if amount and expiries.is_file():
        ledger = json.loads(expiries.read_bytes())
        assert ledger['schema'] == 'elastos.protected-content.custody-prelisting-expiries/v1'
        if cid in ledger['entries'].get(pool, {}):
            return 0
    return amount


def held_copy(data_dir, cid, owner=None, pool=None):
    return charged_copy_bytes(data_dir, cid, owner, pool) > 0


def local_pins(data_dir, cids):
    """Match this Home's private Kubo identity and each exact recursive pin, offline."""
    coords = data_dir / 'ipfs-coords.json'
    if not coords.is_file():
        return False
    state = json.loads(coords.read_bytes())
    assert state['offline'] is True and 0 < state['api_port'] < 65536
    peer = json.loads((data_dir / 'ipfs-repo/config').read_bytes())['Identity']['PeerID']
    assert peer

    def post(method):
        with contextlib.closing(http.client.HTTPConnection('127.0.0.1', state['api_port'], timeout=3)) as client:
            client.request('POST', '/api/v0/' + method)
            response = client.getresponse()
            return json.loads(response.read()) if response.status == 200 else {}

    try:
        if post('id').get('ID') != peer:
            return False
        for cid in cids:
            assert re.fullmatch(r'b[a-z2-7]{30,109}|Qm[1-9A-HJ-NP-Za-km-z]{44}', cid)
            pins = post('pin/ls?arg=' + cid + '&type=recursive&offline=true').get('Keys', {})
            if set(pins) != {cid} or pins[cid].get('Type') != 'recursive':
                return False
    except (OSError, http.client.HTTPException):
        return False
    return True


def has_verified_audio(sample):
    if sample.get('audio_muted'):
        return False
    if float(sample.get('audio_volume', 0) or 0) <= 0:
        return False
    decoded = int(sample.get('audio_decoded_bytes', 0) or 0)
    peak = max(
        float(sample.get('audio_max_peak', 0) or 0),
        float(sample.get('audio_peak', 0) or 0),
    )
    if sample.get('audio_context_state') == 'running' and peak <= 0.001:
        return False
    return decoded > 0 or peak > 0.001


def fresh_playback(play, mint, started_ms):
    assert play['same_mint'] == mint and HEX_ID.fullmatch(play['viewer_handle_sha256'])
    assert started_ms <= play['open_requested_at'] <= play['first_read_requested_at']
    assert play['presented_frames'] > 2 and play['successful_reads'] > 0
    assert has_verified_audio(play), 'Playback proof missing genuine non-silent decoded audio'


def failover_read(before, result, mint, handle, stopped_ms):
    assert before['same_mint'] == result['same_mint'] == mint
    assert before['viewer_handle_sha256'] == result['viewer_handle_sha256'] == handle
    assert result['after']['time'] > before['old_buffer_end'] and not result['after']['error']
    assert result['after']['presented_frames'] > before['presented_frames'] > 2
    assert has_verified_audio(result['after']), 'Failover proof missing genuine non-silent decoded audio'
    assert (
        int(result['after'].get('audio_decoded_bytes', 0) or 0)
        > int(before.get('audio_decoded_bytes', 0) or 0)
        or float(result['after'].get('audio_peak', 0) or 0) > 0.001
        or float(result['after'].get('audio_max_peak', 0) or 0) > 0.001
    ), 'Failover proof did not advance decoded audio'
    matches = [row for row in result['fresh_successful_reads']
               if row['requested_at'] >= stopped_ms and row['app'] == 'elacity-player'
               and row['mint_id'] == mint and row['viewer_handle_sha256'] == handle
               and row['session_matches_request'] and row['read_bytes'] > 0 and 200 <= row['status'] < 300
               and row['segment_index'] > before['prior_max_segment']]
    assert matches, 'No same-session segment read beyond the pre-shutdown buffer'
    return min(matches, key=lambda row: row['requested_at'])


def manifest_settings_hash(raw):
    manifest = json.loads(raw)
    for component in manifest['external'].values():
        provider = component.get('provider_runtime')
        if isinstance(provider, dict):
            provider.setdefault('runtime_only', False)
        for platform in component['platforms'].values():
            for name in ('cid', 'checksum', 'url', 'release_path', 'size'):
                if platform.get(name) is None:
                    platform.pop(name, None)
    return fingerprint(manifest)


def fingerprint(value):
    return hashlib.sha256(json.dumps(value, separators=(',', ':'), sort_keys=True,
                                     ensure_ascii=False).encode()).hexdigest()


def file_hash(path):
    with path.open('rb') as stream:
        digest = hashlib.sha256()
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
        return digest.hexdigest()


DRIVERS = set("""campaign.py candidate_stage.py fork_fixture.py six_homes.py channel_preflight.py
bootstrap_preflight.py bound_listing.py member_enrollment.py replica_observation.py
browser-journey.mjs buyer-journey.mjs viewer-journey.mjs market-share.mjs market-wallet.mjs
viewer-wallet.mjs enroll-pool.mjs create-fork-channel.cjs""".split())


def bound_fixture_inputs(fixture, receipt, media):
    expected = receipt['fixture_files_sha256']
    assert DRIVERS <= expected.keys(), 'Missing a required six-Home driver from staging receipt'
    actual_files = {p.name for p in fixture.iterdir()
                    if p.suffix in ('.py', '.mjs', '.js', '.cjs', '.sb', '.sh')}
    assert actual_files <= expected.keys(), 'Fixture contains an unbound executable source'
    for name, sha in expected.items():
        assert re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_.-]*', name)
        path = fixture / name
        assert not path.is_symlink() and file_hash(path) == sha, 'Fixture source changed since staging'
    hashes = {kind:file_hash(path) for kind, path in media.items()}
    assert set(hashes) == {'video', 'pdf'} and hashes == receipt['media_sha256'], 'Media changed since staging'
    tools = receipt['fixture_tools']
    assert {'python', 'anvil', 'chromium', 'node', 'playwright_lock', 'viem_lock'} <= tools.keys()
    assert tools.keys() & {'bwrap', 'sandbox_exec', 'sandbox-exec'}, 'Missing isolation tool'
    assert Path(tools['python']['path']).samefile(sys.executable), 'Different Python interpreter'
    result = {}
    for name, tool in tools.items():
        assert re.fullmatch('[a-z0-9_-]+', name)
        path = Path(tool['path'])
        assert path.is_absolute() and file_hash(path) == tool['sha256'], 'Fixture tool changed since staging'
        result[name] = tool['sha256']
    return dict(fixture_files_sha256=expected.copy(), media_sha256=hashes, tools_sha256=result)


def full_pool_proof(raw, mint):
    """Read the completed three-member provision and content receipt from the v6 journal."""
    payload = raw[40:]
    assert raw[:8] == b'epc-mj06' and payload[:32].hex() == mint
    assert hashlib.sha256(b'elastos/protected-content/runtime-mint-journal/v6' + payload).digest() == raw[8:40]
    stream = io.BytesIO(payload[32:])

    def take(n):
        value = stream.read(n)
        assert len(value) == n, 'Truncated mint journal'
        return value

    def number(n):
        return int.from_bytes(take(n), 'big')

    take(number(4))  # content identity
    take(16)         # content access id
    take(number(4))  # envelope
    take(number(4))  # policy
    take(32)         # key commitment
    assert take(3) == bytes([2, 3, 3])
    holders = {}
    for _ in range(3):
        key = take(32)
        take(32 * 3 + 1)  # operator, failure domain, state root and effect
        if number(1) == 0:
            return None
        take(32)  # provisioning operation
        holders[key.hex()] = dict(record=take(32).hex(), size=number(4))
    assert len(holders) == 3
    if take(2) != bytes([1, 1]):  # custody provisioned and content availability verified
        return None
    for _ in range(5):
        take(number(2))
    assert number(4) >= 3 and number(4) >= 3
    take(8)
    return dict(holders=holders, content_receipt=take(32).hex(),
                journal_sha256=hashlib.sha256(raw).hexdigest())


def verified_copy_ack(summary, cid, did, receipts, record, verify_signature, quorum):
    """Check the member signature and bind its copy to the journaled acknowledgment."""
    assert summary['verified'] and summary['cid'] == cid and summary['signer_did'] == did
    ack = summary['mint_replica_ack']
    verify_signature(ack, did, 'elastos.protected-content.mint-replica-receipt.v1')
    binding = ack['payload']
    assert HEX_ID.fullmatch(binding['grant_sha256'])
    original = receipts[binding['receipt_sha256']]
    assert original['replicas'] >= 1 and original['status'] == summary['status']
    assert summary['status'] in ('local_pinned', 'available', 'network_available')
    ack_digest = fingerprint(ack)
    if quorum:
        assert binding.get('retained_handoff') == 'elastos.protected-content.mint-handoff/v1'
        assert ack_digest == record['ack'] and fingerprint(binding) == record['binding']
    return ack_digest


def verified_member_copies(proof, data, cid, creator, dids, verify_signature, *,
                           pool_fingerprint=None, creator_receipt_offset=None):
    """Bind both remote signatures to the exact Creator receipt and original member records."""
    roles = ['custody-a', 'custody-b'] if 'missing' in proof else ['custody-a', 'custody-b', 'custody-c']
    receipts = {}
    creator_receipt = None
    owner_receipt = None
    full_owner = creator in roles and 'missing' not in proof
    if full_owner:
        assert pool_fingerprint and creator_receipt_offset is not None and creator_receipt_offset >= 0
    for role in dict.fromkeys([creator, *roles]):
        log = data(role) / 'ElastOS/SystemServices/Content/availability-receipts.jsonl'
        rows = {}
        raw_log = log.read_bytes()
        if role == creator and full_owner:
            raw_log = raw_log[creator_receipt_offset:]
        for raw in raw_log.splitlines():
            receipt = json.loads(raw)
            if receipt['payload']['cid'] != cid:
                continue
            verify_signature(receipt, dids[role], 'elastos.content.availability.receipt.v1')
            payload = receipt['payload']
            receipt_hash = fingerprint(receipt)
            rows[receipt_hash] = payload
            if (role == creator and full_owner and creator_receipt is None and
                    payload['policy'] in ('local_ensure_pin', 'local_object_import') and
                    payload['status'] == 'local_pinned' and payload['replicas'] == 1 and
                    payload['publisher_did'] == dids[creator]):
                owner_receipt = receipt_hash
            if role == creator and hashlib.sha256(raw).hexdigest() == proof['content_receipt']:
                creator_receipt = receipt['payload']
        receipts[role] = rows
    assert creator_receipt, 'Creator receipt differs from the journaled receipt'
    result = {}
    for role in roles:
        matches = []
        for key, record in proof['holders'].items():
            share = find_share(data(role), dict(key=key, **record))
            if share:
                matches.append((key, record, share))
        assert len(matches) == 1, 'No unique bound share on this Home'
        key, record, share = matches[0]
        if role == creator:
            if 'missing' in proof:
                # Runtime retained the local custody ACK digest in the quorum journal.
                # The member path also emits its own signed single-copy Content receipt.
                for peer in creator_receipt['peer_selection']['replicas']:
                    summary = peer.get('remote_receipt') or {}
                    if peer.get('node_did') == dids[role] and 'mint_replica_ack' in summary:
                        verified_copy_ack(summary, cid, dids[role], receipts[role], record,
                                          verify_signature, True)
                assert held_copy(data(role), cid)
                outbox = data(role) / 'protected-content/custody-mint-handoffs.json'
                pending = json.loads(outbox.read_bytes())[proof['missing']['operation']]
                assert pending['cid'] == cid and not pending['delivered']
                assert any(row['policy'] in ('local_ensure_pin', 'local_object_import') and row['replicas'] == 1
                           and row['status'] in ('local_pinned', 'available', 'network_available')
                           for row in receipts[role].values())
            else:
                local = [p for p in creator_receipt['peer_selection']['replicas']
                         if p.get('role') == 'local' and p.get('node_did') == dids[role]]
                assert len(local) == 1 and local[0]['status'] == 'local_pinned'
                assert owner_receipt, 'No fresh signed owner copy receipt before the aggregate'
                charge = promoted_owner_charge(data(role), cid, dids[creator], pool_fingerprint)
                assert charge > 0, 'No promoted charged owner copy for the minter, pool and content CID'
                assert local_pins(data(role), [cid]), 'Owner private store lacks the recursive content pin'
            result[role] = dict(copy_kind='custody_handoff' if 'missing' in proof else 'custody_member',
                                node_sha256=hashlib.sha256(bytes.fromhex(key)).hexdigest(), share_sha256=share, ack_sha256=record.get('ack'),
                                receipt_sha256=proof['content_receipt'])
            if full_owner:
                result[role].update(member_receipt_sha256=owner_receipt, verified_recursive_pin=cid,
                                    pool_fingerprint=pool_fingerprint, charged_bytes=charge, promoted=True)
            continue
        assert held_copy(data(role), cid)
        peers = [p for p in creator_receipt['peer_selection']['replicas']
                 if p.get('role') == 'remote' and p.get('node_did') == dids[role]]
        assert len(peers) == 1
        summary = peers[0]['remote_receipt']
        ack_digest = verified_copy_ack(summary, cid, dids[role], receipts[role], record,
                                       verify_signature, 'missing' in proof)
        binding = summary['mint_replica_ack']['payload']
        result[role] = dict(node_sha256=hashlib.sha256(bytes.fromhex(key)).hexdigest(), share_sha256=share, ack_sha256=ack_digest,
                            receipt_sha256=binding['receipt_sha256'])
    assert len({r['node_sha256'] for r in result.values()}) == len(roles)
    return result
