"""Regression tests for the installed proof's evidence reader."""
import base64
import concurrent.futures
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from wci_quorum_evidence import (
    COPY, DRIVERS, JOURNAL_DOMAIN, MISSING, SHARE_DOMAIN, bound_fixture_inputs, check_mint_pool, enrolled_pool, file_hash,
    failover_read, find_share, fingerprint, fresh_playback, full_pool_proof, held_copy, journal_proof, local_pins,
    manifest_settings_hash, recipient_slot, retained_delivery, verified_member_copies, wait_before_wallet,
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
        self.pool = 'sha256:' + 'ab' * 32
        self.dids = {r:r+'-identity' for r in ('creator', 'custody-a', 'custody-b', 'custody-c')}
        self.entries = {}
        self.peers = {}
        self.shards = {}
        for role, key in [('custody-a', b'A'), ('custody-b', b'B'), ('custody-c', b'C')]:
            record = b'sealed' + key
            self.shards[role] = record
            row = self.sign(role, dict(cid=self.cid, status='local_pinned', replicas=1, policy='local_ensure_pin',
                                       publisher_did=self.dids[role]))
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
                      + (1).to_bytes(4, 'big') + bytes(32) + (1).to_bytes(4, 'big'))
            store = self.root / role / 'node-shares'
            store.mkdir(parents=True)
            (store / slot.hex()).write_bytes(header + record + b'sp' + digest(SHARE_DOMAIN + header + record + b'sp'))
            path = self.root / role / 'protected-content/custody-member-copies.json'
            path.parent.mkdir()
            path.write_text(json.dumps({'schema':'elastos.protected-content.custody-member-copies/v1',
                                        'copies':[{'cid':self.cid, 'bytes':32, 'owner_did':self.dids['custody-a'],
                                                   'pool_fingerprint':self.pool, 'prelisting':False}]}))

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
        local = dict(role='local', node_did=self.dids[creator], status='local_pinned')
        if hasattr(self, 'owner_summary'):
            local['remote_receipt'] = self.owner_summary
        peers.append(local)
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

    def test_owner_outage_checks_own_ack_when_present(self):
        outbox = self.root / 'custody-a/protected-content/custody-mint-handoffs.json'
        outbox.write_text(json.dumps({(b'i'*32).hex(): dict(cid=self.cid, delivered=False)}))
        self.owner_summary = self.peers['custody-a']['remote_receipt']
        self.assertEqual(set(self.holders('custody-a')), {'custody-a', 'custody-b'})
        ack = self.owner_summary['mint_replica_ack']
        ack['signature'] = 'invalid'
        with self.assertRaises(AssertionError):
            self.holders('custody-a')

    def test_owner_outage_binds_own_ack_to_quorum_journal(self):
        outbox = self.root / 'custody-a/protected-content/custody-mint-handoffs.json'
        outbox.write_text(json.dumps({(b'i'*32).hex(): dict(cid=self.cid, delivered=False)}))
        self.owner_summary = self.peers['custody-a']['remote_receipt']
        binding = self.owner_summary['mint_replica_ack']['payload']
        binding['grant_sha256'] = '12' * 32
        self.owner_summary['mint_replica_ack'] = self.sign('custody-a', binding)
        with self.assertRaises(AssertionError):
            self.holders('custody-a')

    def full_holders(self, offset=0):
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
        return verified_member_copies(proof, self.root.joinpath, self.cid, 'custody-a', self.dids,
                                      self.signature, pool_fingerprint=self.pool, creator_receipt_offset=offset)

    def test_full_owner_member_with_signed_receipt_charge_and_pin(self):
        with patch('wci_quorum_evidence.local_pins', return_value=True) as pin:
            copies = self.full_holders()
        pin.assert_called_once_with(self.root/'custody-a', [self.cid])
        self.assertEqual(set(copies), set(self.shards))
        self.assertEqual(copies['custody-a']['copy_kind'], 'custody_member')
        self.assertEqual(copies['custody-a']['charged_bytes'], 32)
        self.assertTrue(copies['custody-a']['promoted'])
        self.assertNotEqual(copies['custody-a']['member_receipt_sha256'], copies['custody-a']['receipt_sha256'])

    def test_full_owner_publisher_pin_alone(self):
        path = self.root/'custody-a/protected-content/custody-member-copies.json'
        ledger = json.loads(path.read_bytes())
        row = ledger['copies'][0]
        with patch('wci_quorum_evidence.local_pins', return_value=True):
            for fields in [None, {'pool_fingerprint':'other'}, {'owner_did':'other'}, {'cid':'other'}, {'bytes':0}, {'prelisting':True}]:
                with self.subTest(fields=fields), self.assertRaisesRegex(AssertionError, 'charged owner copy'):
                    ledger['copies'] = [] if fields is None else [{**row, **fields}]
                    path.write_text(json.dumps(ledger))
                    self.full_holders()

    def test_full_owner_rejects_remaining_expiry(self):
        expiry = self.root/'custody-a/protected-content/custody-prelisting-expiries.json'
        expiry.write_text(json.dumps({'schema':'elastos.protected-content.custody-prelisting-expiries/v1',
                                      'entries':{self.pool:{self.cid:456}}}))
        with patch('wci_quorum_evidence.local_pins', return_value=True), self.assertRaisesRegex(AssertionError, 'promoted'):
            self.full_holders()

    def test_full_owner_requires_current_single_copy_receipt_and_live_pin(self):
        log = self.root/'custody-a/ElastOS/SystemServices/Content/availability-receipts.jsonl'
        before = log.stat().st_size
        with patch('wci_quorum_evidence.local_pins', return_value=True), self.assertRaisesRegex(AssertionError, 'fresh signed'):
            self.full_holders(before)
        with patch('wci_quorum_evidence.local_pins', return_value=False), self.assertRaisesRegex(AssertionError, 'recursive content pin'):
            self.full_holders()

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
        self.assertIsNone(find_share(self.root/'custody-b', proof['missing'], deliveries={}))

    def test_wallet_already_requested(self):
        (self.root / self.mint.hex()).write_bytes(self.raw_journal())
        with self.assertRaisesRegex(AssertionError, 'before Wallet'):
            wait_before_wallet(self.root, set(), lambda: {'approval'}, set(),
                               concurrent.futures.Future(), 1)

    def test_wallet_quiet_after_quorum_snapshot(self):
        (self.root / self.mint.hex()).write_bytes(self.raw_journal())
        mint, _ = wait_before_wallet(self.root, set(), set, set(), concurrent.futures.Future(), 1)
        self.assertEqual(mint, self.mint.hex())


class RecipientTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.holder = b'B' * 32
        self.key = b'C' * 32
        self.issuer = b'I' * 32
        self.op = b'O' * 32
        self.kid = '0x' + 'ef' * 16
        self.pool = 'sha256:' + '23' * 32
        self.config_hash = 'sha256:' + '45' * 32
        self.cid = 'b' + 'a' * 58
        self.listing = 'b' + 'b' * 58
        self.mint = b'signed mint share'
        self.state = self.root / 'protected-content'
        self.state.mkdir()
        self.write_json('custody-served-pools.json', {'entries':{self.pool:{
            'consent': {'term_days':5, 'signing_key_fingerprint_full':self.pool},
            'served_pool':{'fingerprint_full':self.config_hash},
            'root_path':'pools/' + '12' * 32}}})
        self.slot = recipient_slot(self.root, self.pool, self.config_hash, self.issuer, self.kid, self.key.hex())
        self.slot.parent.mkdir(parents=True)
        self.record = self.contract('custody-node-provisioning-record',
                                    self.frame(b'envelope') + self.frame(b'manifest') +
                                    self.key + self.frame(b'sealed for C'))
        self.missing = dict(key=self.key.hex(), operation=self.op.hex(), size=len(self.record),
                            record=digest(self.record).hex())
        self.identity = self.contract('custody-node-provisioning-record-identity',
                                      digest(self.record) + len(self.record).to_bytes(4, 'big'))
        self.set_ticket(self.op)

    def write_json(self, name, row):
        (self.state / name).write_text(json.dumps(row))

    @staticmethod
    def frame(value):
        return len(value).to_bytes(2, 'big') + value

    @staticmethod
    def contract(name, data, version=b'v1'):
        return b'elastos.protected-content.' + name.encode() + b'/' + version + b'\0' + data

    def signed(self, name, data, version=b'v1'):
        statement = self.contract(name + '-statement', data, version)
        signature = digest(self.issuer + statement) * 2
        return statement, self.contract(name, self.frame(statement) + self.frame(signature), version)

    def set_ticket(self, operation, handoff_version=b'v1'):
        op = self.contract('runtime-custody-provisioning-id', operation)
        self.statement, self.original = self.signed('runtime-custody-provisioning',
            self.issuer + self.frame(self.identity) + self.frame(op) + bytes(16))
        _, self.ticket = self.signed('pool-mint-handoff',
            self.frame(self.mint) + self.frame(self.record) + self.frame(self.original) + self.holder + bytes(16), handoff_version)
        self.write_json('custody-mint-handoffs.json', {self.op.hex():{
            'delivered': False, 'cid':self.cid, 'handoff':base64.b64encode(self.ticket).decode()}})

    def deliveries(self):
        def verify(key, message, signature):
            self.assertEqual(digest(key + message) * 2, signature)
        return dict([retained_delivery(self.root, self.cid, self.missing, digest(self.holder).hex(),
                                       digest(self.mint).hex(), self.issuer, verify)])

    def share(self, original, ticket):
        size = len(self.record).to_bytes(4, 'big')
        slot = bytes.fromhex(self.slot.name)
        when = (50).to_bytes(8, 'big')
        receipt = digest(b'elastos/protected-content/node-share-store/receipt/v1' + slot +
                         digest(self.record) + size + self.op + digest(self.statement) + self.key + when)
        header = (b'epc-ns04' + self.key + slot + when + size + len(original).to_bytes(4, 'big') +
                  receipt + len(ticket).to_bytes(4, 'big'))
        payload = header + self.record + original + ticket
        self.slot.write_bytes(payload + digest(SHARE_DOMAIN + payload))

    def test_pool_issuer_and_enrolled_configuration_have_separate_bindings(self):
        composition = wire({'expected_policy_authority_base64':base64.b64encode(self.issuer).decode()})
        (self.state/'custody-composition.json').write_bytes(composition)
        config_hash = 'sha256:' + digest(composition).hex()
        self.write_json('custody-pool-members.json', {'config_sha256':config_hash})
        self.write_json('custody-pool-notices.json', {'fingerprint_full':config_hash})

        def signed(name, version, signer, fields):
            header = b'elastos.protected-content.' + name.encode()
            statement = header + b'-statement/' + version + b'\0' + fields
            return header + b'/' + version + b'\0' + self.frame(statement) + self.frame(digest(signer + statement)*2)

        def verify(key, body, signature):
            self.assertEqual(signature, digest(key + body)*2)

        def store_descriptor(signer, authority):
            descriptor = signed('pool-descriptor', b'v3', signer, authority + b'enrolled descriptor')
            self.write_json('custody-pool-descriptor.json', {'descriptor_base64':base64.b64encode(descriptor).decode()})
            return digest(descriptor).hex()

        bound = store_descriptor(self.issuer, self.issuer)
        pool, active = enrolled_pool(self.root, bound, verify)
        self.assertEqual(pool, 'sha256:' + digest(self.issuer).hex())
        self.assertEqual(active, config_hash)
        self.assertNotEqual(pool, active)
        for version in (b'v2', b'v3'):
            mint = signed('pool-mint-share', version, self.key, self.issuer + b'mint scope')
            path = self.root / f'mint-{version.decode()}.json'
            path.write_bytes(wire({'mint_share_base64':base64.b64encode(mint).decode()}))
            check_mint_pool(path, digest(mint).hex(), pool, self.key, verify)
            with self.subTest(version=version.decode()), self.assertRaises(AssertionError):
                check_mint_pool(path, digest(mint).hex(), active, self.key, verify)
        for signer, authority in [(self.key, self.issuer), (self.issuer, self.key)]:
            with self.subTest(signer=signer), self.assertRaises(AssertionError):
                enrolled_pool(self.root, store_descriptor(signer, authority), verify)
        with self.assertRaises(AssertionError):
            recipient_slot(self.root, self.pool, self.pool, self.issuer, self.kid, self.key.hex())

    def test_exact_delivery_in_served_slot(self):
        for handoff_version in (b'v1', b'v2'):
            with self.subTest(handoff_version=handoff_version.decode()):
                self.set_ticket(self.op, handoff_version)
                self.share(self.original, self.ticket)
                self.assertEqual(find_share(self.root, self.missing, self.deliveries(), self.slot), file_hash(self.slot))
        self.slot.rename(self.root / self.slot.name)
        self.assertIsNone(find_share(self.root, self.missing, self.deliveries(), self.slot))

    def test_missing_or_substituted_authority(self):
        for original, ticket in [(b'', b''), (self.original, b'another ticket'), (b'other', self.ticket)]:
            with self.subTest(lengths=(len(original), len(ticket))), self.assertRaises(AssertionError):
                self.share(original, ticket)
                find_share(self.root, self.missing, self.deliveries(), self.slot)

    def test_operation_inside_signed_ticket(self):
        self.set_ticket(b'X' * 32)
        with self.assertRaises(AssertionError):
            self.deliveries()

    def test_bound_local_pins(self):
        cids = [self.listing, self.cid]
        for cid in cids:
            self.write_json('custody-member-copies.json', {
                'schema':'elastos.protected-content.custody-member-copies/v1',
                'copies':[{'cid':cid, 'owner_did':'creator', 'pool_fingerprint':self.pool, 'bytes':13}]})
            self.assertTrue(held_copy(self.root, cid, 'creator', self.pool))
            self.assertFalse(held_copy(self.root, cid, 'another-creator', self.pool))
        repo = self.root / 'ipfs-repo'
        repo.mkdir()
        (repo/'config').write_text(json.dumps({'Identity':{'PeerID':'member-c'}}))
        (self.root/'ipfs-coords.json').write_text(json.dumps({'offline':True, 'api_port':12345}))
        pins = {cid:{'Type':'recursive'} for cid in cids}
        for peer, listing, content, expected in [
            ('member-c', self.listing, self.cid, True), ('member-b', self.listing, self.cid, False),
            ('member-c', self.cid, self.cid, False), ('member-c', self.listing, None, False)]:
            with self.subTest(peer=peer, listing=listing, content=content), patch('http.client.HTTPConnection') as http:
                connection = http.return_value
                response = connection.getresponse.return_value
                response.status = 200
                response.read.side_effect = [wire({'ID':peer}), wire({'Keys':{listing:pins[listing]}}),
                                             wire({'Keys':{content:pins[content]} if content else {}})]
                self.assertEqual(local_pins(self.root, cids), expected)
                if expected:
                    self.assertEqual([call.args for call in connection.request.call_args_list], [
                        ('POST','/api/v0/id'), *[('POST','/api/v0/pin/ls?arg='+cid+'&type=recursive&offline=true')
                                                for cid in cids]])

    def test_playback_requires_new_open_and_read(self):
        play = dict(same_mint='mint', viewer_handle_sha256='ab'*32, presented_frames=4, successful_reads=1,
                    open_requested_at=101, first_read_requested_at=102,
                    audio_muted=False, audio_volume=1.0, audio_decoded_bytes=1200,
                    audio_peak=0.25, audio_max_peak=0.25, audio_context_state='running')
        fresh_playback(play, 'mint', 100)
        for fields in [dict(open_requested_at=99), dict(first_read_requested_at=98), dict(same_mint='other'),
                       dict(audio_decoded_bytes=0, audio_peak=0.0, audio_max_peak=0.0),
                       dict(audio_muted=True), dict(audio_peak=0.0, audio_max_peak=0.0, audio_context_state='running')]:
            with self.subTest(fields=fields), self.assertRaises(AssertionError):
                fresh_playback({**play, **fields}, 'mint', 100)

    def test_failover_requires_post_shutdown_read_beyond_old_buffer(self):
        scope = dict(same_mint='mint', viewer_handle_sha256='handle')
        before = dict(**scope, old_buffer_end=7.0, prior_max_segment=2, presented_frames=22, audio_decoded_bytes=600)
        part = dict(app='elacity-player', mint_id='mint', viewer_handle_sha256='handle',
                    session_matches_request=True, read_bytes=50, requested_at=103, status=200, segment_index=3)
        after = dict(time=7.5, presented_frames=101, error=0, audio_muted=False, audio_volume=1.0,
                     audio_decoded_bytes=2400, audio_peak=0.3, audio_max_peak=0.3, audio_context_state='running')
        result = dict(**scope, after=after, fresh_successful_reads=[part])
        self.assertEqual(failover_read(before, result, 'mint', 'handle', 102), part)
        for fields in [dict(requested_at=100), dict(segment_index=2), dict(viewer_handle_sha256='other')]:
            with self.subTest(fields=fields), self.assertRaises(AssertionError):
                failover_read(before, {**result, 'fresh_successful_reads':[{**part, **fields}]}, 'mint', 'handle', 102)
        with self.assertRaises(AssertionError):
            failover_read(before, {**result, 'after':dict(**{**after, 'time': 7.0})}, 'mint', 'handle', 102)
        with self.assertRaises(AssertionError):
            failover_read(before, {**result, 'after':dict(**{**after, 'audio_decoded_bytes': 600, 'audio_peak': 0.0, 'audio_max_peak': 0.0})}, 'mint', 'handle', 102)

    def test_manifest_defaults_and_integrity(self):
        def manifest(runtime, platform):
            return wire({'external':{'provider':{'provider_runtime':runtime, 'platforms':{'host':platform}}}})
        staged = manifest_settings_hash(manifest({}, {'checksum':'abc', 'size':None}))
        observed = manifest_settings_hash(manifest({'runtime_only':False}, {'checksum':'abc'}))
        self.assertEqual(observed, staged)
        for runtime, platform in [({'runtime_only':True}, {'checksum':'abc'}), ({}, {'checksum':'xyz'}),
                                  ({}, {'checksum':'abc', 'unknown':None})]:
            self.assertNotEqual(manifest_settings_hash(manifest(runtime, platform)), staged)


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
