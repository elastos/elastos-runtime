"""Regression tests for the installed proof's evidence reader."""
import concurrent.futures
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from wci_quorum_evidence import (
    COPY, JOURNAL_DOMAIN, MISSING, SHARE_DOMAIN, find_share, journal_proof, verify_holders,
    wait_before_wallet,
)


def digest(raw):
    return hashlib.sha256(raw).digest()


def fingerprint(item):
    return digest(json.dumps(item, separators=(',', ':'), sort_keys=True).encode()).hex()


class EvidenceTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.mint = b'M' * 32
        self.cid = 'test-object'
        self.signed = {'payload': {'cid': self.cid}, 'signature': 'fixture', 'signer_did': 'creator'}
        self.raw = json.dumps(self.signed, separators=(',', ':')).encode()
        self.missing = MISSING.pack(b'C'*32, b'i'*32, digest(b'c'), 1, digest(self.raw))
        self.entries = []
        self.acks = []
        for role, key in [('custody-a', b'A'), ('custody-b', b'B')]:
            record = b'sealed' + key
            ack = digest(role.encode())
            self.entries.append(COPY.pack(key*32, b'o'*32, digest(record), len(record),
                                          b'r'*32, ack, b'g'*32))
            self.acks.append(dict(member_role=role, acknowledgment_sha256=ack.hex(),
                                  signature_verified=True, matches_member_original=True))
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
        log = self.root / 'creator/ElastOS/SystemServices/Content/availability-receipts.jsonl'
        log.parent.mkdir(parents=True)
        log.write_bytes(self.raw + b'\n')

    def raw_journal(self):
        payload = self.mint + self.missing + b''.join(self.entries)
        return b'epc-mj08' + digest(JOURNAL_DOMAIN + payload) + payload

    def proof(self):
        return journal_proof(self.raw_journal(), self.mint.hex())

    def holders(self):
        obs = {'creator': {'receipts':[dict(cid=self.cid, receipt_sha256=fingerprint(self.signed),
                                             remote_copy_acknowledgments=self.acks)]}}
        return verify_holders(self.proof(), self.root.joinpath, obs, self.cid)

    def test_two_roles_with_exact_share_and_copy(self):
        self.assertEqual(set(self.holders()), {'custody-a', 'custody-b'})

    def test_duplicate_key(self):
        self.entries[1] = self.entries[0]
        with self.assertRaises(AssertionError):
            self.proof()

    def test_swapped_member_ack(self):
        self.acks[0]['member_role'], self.acks[1]['member_role'] = 'custody-b', 'custody-a'
        with self.assertRaises(AssertionError):
            self.holders()

    def test_records_for_unrelated_item_do_not_prove_repair(self):
        self.assertIsNone(find_share(self.root/'custody-b', self.proof()['missing'], handoff=True))

    def test_wallet_already_requested(self):
        (self.root / self.mint.hex()).write_bytes(self.raw_journal())
        with self.assertRaisesRegex(AssertionError, 'before Wallet'):
            wait_before_wallet(self.root, set(), lambda: {'approval'}, set(),
                               concurrent.futures.Future(), 1)

    def test_wallet_quiet_after_quorum_snapshot(self):
        (self.root / self.mint.hex()).write_bytes(self.raw_journal())
        mint, _ = wait_before_wallet(self.root, set(), set, set(), concurrent.futures.Future(), 1)
        self.assertEqual(mint, self.mint.hex())


if __name__ == '__main__':
    unittest.main()
