"""Regression tests for the installed proof's evidence reader."""
import concurrent.futures
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

from wci_quorum_evidence import (
    COPY, DRIVERS, JOURNAL_DOMAIN, MISSING, SHARE_DOMAIN, bound_fixture_inputs, file_hash,
    find_share, fingerprint, full_pool_proof, journal_proof, verified_member_copies, wait_before_wallet,
)


def digest(raw):
    return hashlib.sha256(raw).digest()


def wire(row):
    return json.dumps(row, separators=(',', ':')).encode()


class EvidenceTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.mint = b'M' * 32
        self.cid = 'test-object'
        self.dids = {r:r+'-identity' for r in ('creator', 'custody-a', 'custody-b', 'custody-c')}
        self.entries = {}
        self.peers = {}
        self.shards = {}
        for role, key in [('custody-a', b'A'), ('custody-b', b'B'), ('custody-c', b'C')]:
            record = b'sealed' + key
            self.shards[role] = record
            row = self.sign(role, dict(cid=self.cid, status='local_pinned', replicas=1, policy='local_ensure_pin'))
            self.log(role, row)
            binding = dict(grant_sha256=digest(role.encode()).hex(), receipt_sha256=fingerprint(row),
                           retained_handoff='elastos.protected-content.mint-handoff/v1')
            ack = self.sign(role, binding)
            self.peers[role] = dict(node_did=self.dids[role], role='remote',
                                    remote_receipt=dict(verified=True, status='local_pinned', cid=self.cid,
                                                        signer_did=self.dids[role], mint_replica_ack=ack))
            self.entries[role] = COPY.pack(key*32, b'o'*32, digest(record), len(record), b'r'*32,
                                           bytes.fromhex(fingerprint(ack)), bytes.fromhex(fingerprint(binding)))
            slot = digest(record + b'slot')
            header = (b'epc-ns02' + key*32 + slot + bytes(8) + len(record).to_bytes(4, 'big')
                      + bytes(4+32+4))
            store = self.root / role / 'node-shares'
            store.mkdir(parents=True)
            (store / slot.hex()).write_bytes(header + record + digest(SHARE_DOMAIN + header + record))
            path = self.root / role / 'protected-content/custody-member-copies.json'
            path.parent.mkdir()
            path.write_text(json.dumps({'schema':'elastos.protected-content.custody-member-copies/v1',
                                        'copies':[{'cid':self.cid, 'bytes':32}]}))

    def sign(self, role, payload):
        return dict(payload=payload, signer_did=self.dids[role], signature=fingerprint(payload))

    def signature(self, row, did, domain):
        self.assertIn(domain, ('elastos.content.availability.receipt.v1',
                               'elastos.protected-content.mint-replica-receipt.v1'))
        self.assertEqual(row['signer_did'], did)
        self.assertEqual(row['signature'], fingerprint(row['payload']))

    def log(self, role, row):
        log = self.root / role / 'ElastOS/SystemServices/Content/availability-receipts.jsonl'
        log.parent.mkdir(parents=True, exist_ok=True)
        with log.open('ab') as out:
            out.write(wire(row) + b'\n')

    def creator_receipt(self, creator, full=False):
        roles = list(self.peers) if full else ['custody-a', 'custody-b']
        peers = [self.peers[r] for r in roles if r != creator]
        peers.append(dict(role='local', node_did=self.dids[creator], status='local_pinned'))
        row = self.sign(creator, dict(cid=self.cid, status='network_available', replicas=len(roles),
                                      policy='verified', peer_selection=dict(replicas=peers)))
        self.log(creator, row)
        return digest(wire(row))

    def raw_journal(self, creator='creator'):
        content = self.creator_receipt(creator)
        missing = MISSING.pack(b'C'*32, b'i'*32, digest(b'c'), 1, content)
        payload = self.mint + missing + self.entries['custody-a'] + self.entries['custody-b']
        return b'epc-mj08' + digest(JOURNAL_DOMAIN + payload) + payload

    def holders(self, creator='creator'):
        proof = journal_proof(self.raw_journal(creator), self.mint.hex())
        return verified_member_copies(proof, self.root.joinpath, self.cid, creator, self.dids, self.signature)

    def test_two_roles_with_exact_share_and_copy(self):
        self.assertEqual(set(self.holders()), {'custody-a', 'custody-b'})

    def test_local_owner_and_remote_member(self):
        outbox = self.root / 'custody-a/protected-content/custody-mint-handoffs.json'
        outbox.write_text(json.dumps({(b'i'*32).hex(): dict(cid=self.cid, delivered=False)}))
        self.assertEqual(set(self.holders('custody-a')), {'custody-a', 'custody-b'})
        (self.root / 'custody-a/protected-content/custody-member-copies.json').unlink()
        with self.assertRaises(AssertionError):
            self.holders('custody-a')

    def test_full_owner_requires_both_remote_original_receipts(self):
        content = self.creator_receipt('custody-a', full=True)
        nested = (1).to_bytes(4,'big') + b'x'
        data = self.mint + nested + bytes(16) + nested*2 + bytes(32) + bytes([2, 3, 3])
        for role in self.shards:
            fields = COPY.unpack(self.entries[role])
            node, op, record, size = fields[:4]
            data += node + bytes(97) + bytes([1]) + op + record + size.to_bytes(4,'big')
        data += bytes([1, 1]) + (b'\0\1a' * 5) + (3).to_bytes(4,'big')*2 + bytes(8) + content
        raw = b'epc-mj06' + digest(b'elastos/protected-content/runtime-mint-journal/v6' + data) + data
        proof = full_pool_proof(raw, self.mint.hex())
        self.assertEqual(set(verified_member_copies(proof, self.root.joinpath, self.cid,
                         'custody-a', self.dids, self.signature)), set(self.shards))

    def test_duplicate_key(self):
        self.entries['custody-b'] = self.entries['custody-a']
        with self.assertRaises(AssertionError):
            self.holders()

    def test_generic_copy_cannot_stand_in_for_handoff(self):
        binding = self.peers['custody-b']['remote_receipt']['mint_replica_ack']['payload']
        del binding['retained_handoff']
        self.peers['custody-b']['remote_receipt']['mint_replica_ack'] = self.sign('custody-b', binding)
        with self.assertRaises(AssertionError):
            self.holders()

    def test_swapped_member_ack(self):
        self.peers['custody-a']['node_did'] = self.dids['custody-b']
        with self.assertRaises(AssertionError):
            self.holders()

    def test_records_for_unrelated_item_do_not_prove_repair(self):
        proof = journal_proof(self.raw_journal(), self.mint.hex())
        self.assertIsNone(find_share(self.root/'custody-b', proof['missing'], handoff=True))

    def test_wallet_already_requested(self):
        (self.root / self.mint.hex()).write_bytes(self.raw_journal())
        with self.assertRaisesRegex(AssertionError, 'before Wallet'):
            wait_before_wallet(self.root, set(), lambda: {'approval'}, set(),
                               concurrent.futures.Future(), 1)

    def test_wallet_quiet_after_quorum_snapshot(self):
        (self.root / self.mint.hex()).write_bytes(self.raw_journal())
        mint, _ = wait_before_wallet(self.root, set(), set, set(), concurrent.futures.Future(), 1)
        self.assertEqual(mint, self.mint.hex())


class ProvenanceTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.media = {}
        for kind in ('video', 'pdf'):
            self.media[kind] = self.root / kind
            self.media[kind].write_bytes(kind.encode())
        for name in DRIVERS:
            (self.root / name).write_text(name)
        python = Path(sys.executable)
        self.receipt = dict(fixture_files_sha256={name:file_hash(self.root/name) for name in DRIVERS},
                            media_sha256={k:file_hash(p) for k,p in self.media.items()},
                            fixture_tools={k:{'path':str(python), 'sha256':file_hash(python)}
                                           for k in ('python', 'node', 'anvil', 'chromium', 'playwright_lock', 'viem_lock', 'bwrap')})

    def observe(self):
        return bound_fixture_inputs(self.root, self.receipt, self.media)

    def test_portable_evidence_omits_local_paths(self):
        result = json.dumps(self.observe())
        self.assertNotIn(str(self.root), result)
        self.assertNotIn(sys.executable, result)

    def test_substituted_media(self):
        self.media['video'].write_bytes(b'changed')
        with self.assertRaises(AssertionError):
            self.observe()

    def test_modified_driver(self):
        (self.root/'browser-journey.mjs').write_bytes(b'changed')
        with self.assertRaises(AssertionError):
            self.observe()

    def test_missing_driver(self):
        del self.receipt['fixture_files_sha256']['six_homes.py']
        with self.assertRaises(AssertionError):
            self.observe()

    def test_unbound_executable(self):
        (self.root/'launcher.sh').write_text('changed')
        with self.assertRaises(AssertionError):
            self.observe()

    def test_wrong_tool_digest(self):
        self.receipt['fixture_tools']['anvil']['sha256'] = '0'*64
        with self.assertRaises(AssertionError):
            self.observe()


if __name__ == '__main__':
    unittest.main()
