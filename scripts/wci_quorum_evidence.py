"""Read the installed Runtime's v8 quorum journal and check the three Home stores."""
import hashlib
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


def find_share(data_dir, expected, handoff=False):
    for path in data_dir.rglob('node-shares/*'):
        if not HEX_ID.fullmatch(path.name) or not path.is_file():
            continue
        raw = path.read_bytes()
        if raw[:8] not in (b'epc-ns01', b'epc-ns02', b'epc-ns04'):
            continue
        if raw[8:40].hex() != expected['key']:
            continue
        if handoff and raw[:8] != b'epc-ns04':
            continue
        offset = 120 if raw[:8] == b'epc-ns01' else 124
        size = int.from_bytes(raw[80:84], 'big')
        record = raw[offset:offset + size]
        if size != expected['size'] or hashlib.sha256(record).hexdigest() != expected['record']:
            continue
        assert raw[40:72].hex() == path.name
        assert hashlib.sha256(SHARE_DOMAIN + raw[:-32]).digest() == raw[-32:]
        return hashlib.sha256(raw).hexdigest()
    return None


def held_copy(data_dir, cid):
    path = data_dir / 'protected-content/custody-member-copies.json'
    if not path.is_file():
        return False
    rows = json.loads(path.read_bytes())
    assert rows['schema'] == 'elastos.protected-content.custody-member-copies/v1'
    return any(row['cid'] == cid and row['bytes'] > 0 for row in rows['copies'])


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


def verified_member_copies(proof, data, cid, creator, dids, verify_signature):
    """Bind both remote signatures to the exact Creator receipt and original member records."""
    roles = ['custody-a', 'custody-b'] if 'missing' in proof else ['custody-a', 'custody-b', 'custody-c']
    receipts = {}
    creator_receipt = None
    for role in dict.fromkeys([creator, *roles]):
        log = data(role) / 'ElastOS/SystemServices/Content/availability-receipts.jsonl'
        rows = {}
        for raw in log.read_bytes().splitlines():
            receipt = json.loads(raw)
            if receipt['payload']['cid'] != cid:
                continue
            verify_signature(receipt, dids[role], 'elastos.content.availability.receipt.v1')
            rows[fingerprint(receipt)] = receipt['payload']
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
            result[role] = dict(copy_kind='custody_handoff' if 'missing' in proof else 'publisher_pin',
                                node_sha256=hashlib.sha256(bytes.fromhex(key)).hexdigest(), share_sha256=share, ack_sha256=record.get('ack'),
                                receipt_sha256=proof['content_receipt'])
            continue
        assert held_copy(data(role), cid)
        peers = [p for p in creator_receipt['peer_selection']['replicas']
                 if p.get('role') == 'remote' and p.get('node_did') == dids[role]]
        assert len(peers) == 1
        summary = peers[0]['remote_receipt']
        assert summary['verified'] and summary['cid'] == cid and summary['signer_did'] == dids[role]
        ack = summary['mint_replica_ack']
        verify_signature(ack, dids[role], 'elastos.protected-content.mint-replica-receipt.v1')
        binding = ack['payload']
        assert HEX_ID.fullmatch(binding['grant_sha256'])
        original = receipts[role][binding['receipt_sha256']]
        assert original['replicas'] >= 1 and original['status'] == summary['status']
        assert summary['status'] in ('local_pinned', 'available', 'network_available')
        ack_digest = fingerprint(ack)
        if 'missing' in proof:
            assert binding.get('retained_handoff') == 'elastos.protected-content.mint-handoff/v1'
            assert ack_digest == record['ack'] and fingerprint(binding) == record['binding']
        result[role] = dict(node_sha256=hashlib.sha256(bytes.fromhex(key)).hexdigest(), share_sha256=share, ack_sha256=ack_digest,
                            receipt_sha256=binding['receipt_sha256'])
    assert len({r['node_sha256'] for r in result.values()}) == len(roles)
    return result
