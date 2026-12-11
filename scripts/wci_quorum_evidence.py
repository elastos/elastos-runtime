"""Read the installed Runtime's v8 quorum journal and check the three Home stores."""
import hashlib
import json
import re
import struct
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
        holders[node.hex()] = dict(record=record.hex(), size=size, ack=ack.hex())
    assert all(any(field) for field in (key, operation, share, content)) and missing['size'] > 0
    assert len(holders) == 2 and key.hex() not in holders
    assert len({row['ack'] for row in holders.values()}) == 2
    return dict(missing=missing, holders=holders, content_receipt=content.hex(),
                journal_sha256=hashlib.sha256(raw).hexdigest())


def wait_before_wallet(journal, prior, approval_ids, original_wallet, publish, timeout):
    # Capture the journal first, then read Wallet. A late sample cannot pass.
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        paths = [p for p in journal.glob('*') if HEX_ID.fullmatch(p.name) and p.name not in prior]
        assert len(paths) <= 1, 'Creator started another mint attempt'
        if paths:
            path = paths[0]
            raw = path.read_bytes()
            if raw.startswith(b'epc-mj08'):
                assert approval_ids() == original_wallet, 'Quorum was not observed before Wallet'
                return path.name, journal_proof(raw, path.name)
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


def verify_holders(proof, data, observation, cid):
    expected_roles = {'custody-a', 'custody-b'}
    log = data('creator') / 'ElastOS/SystemServices/Content/availability-receipts.jsonl'
    raw = next((line for line in log.read_bytes().splitlines()
                if hashlib.sha256(line).hexdigest() == proof['content_receipt']), None)
    assert raw, 'Creator receipt does not match the bytes committed in the journal'
    fingerprint = hashlib.sha256(json.dumps(json.loads(raw), sort_keys=True,
                                 separators=(',', ':'), ensure_ascii=False).encode()).hexdigest()
    for receipt in observation['creator']['receipts']:
        if receipt['cid'] != cid or receipt['receipt_sha256'] != fingerprint:
            continue
        roles = {}
        for ack in receipt['remote_copy_acknowledgments']:
            role = ack['member_role']
            if role not in expected_roles:
                continue
            assert ack['signature_verified'] and ack['matches_member_original']
            candidates = [(node, entry) for node, entry in proof['holders'].items()
                          if entry['ack'] == ack['acknowledgment_sha256']]
            assert len(candidates) == 1
            node, entry = candidates[0]
            share = find_share(data(role), dict(key=node, **entry))
            assert share and held_copy(data(role), cid)
            roles[role] = dict(node=node, share_sha256=share, ack_sha256=entry['ack'])
        if set(roles) == expected_roles:
            assert len({r['node'] for r in roles.values()}) == 2
            return roles
    raise AssertionError('Missing two signed custody copy receipts bound to the quorum journal')
