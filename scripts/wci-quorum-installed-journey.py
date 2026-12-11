#!/usr/bin/env python3
"""Run #690 on six fresh installations staged by the #660 Playwright/Anvil fixture.

Stage the candidate with candidate_stage.py build SHA and candidate_stage.py stage SHA
in a dedicated fixture copy. Supply its directory and fresh staging root below.
The fixture owns the ephemeral fork, browser and Home processes.
"""
import argparse
import concurrent.futures
import contextlib
import json
import os
from pathlib import Path
import re
import sys
import time

from wci_quorum_evidence import HEX_ID, find_share, held_copy, verify_holders, wait_before_wallet


def wait_for(check, description, timeout=90):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = check()
        if result:
            return result
        time.sleep(.25)
    raise TimeoutError(description)


def active(gateways, expected):
    roles = {role for role, proc in gateways.items()
             if role.startswith('custody-') and proc.poll() is None}
    assert roles == set(expected), 'Unexpected custody topology'


def run(args):
    from bound_listing import bound_listing, confirm_mint_event
    from campaign import Browser, creator_wallet_approvals, mint_record, tx_for
    from candidate_stage import ROLES, SCRATCH, EVIDENCE, data, digest, git, tree_digest
    from channel_preflight import create
    from fork_fixture import fork, rpc
    from member_enrollment import observed
    from replica_observation import storage_evidence
    from six_homes import Homes, run as home_command

    assert re.fullmatch('[0-9a-f]{40}', args.sha) and git('rev-parse', 'HEAD') == args.sha
    assert not git('status', '--porcelain'), 'Use the clean staged candidate'
    bound = SCRATCH / 'bound-source' / args.sha
    receipt = json.loads((EVIDENCE / 'candidate-staging.json').read_bytes())
    assert receipt['source'] == args.sha and receipt['tree'] == git('rev-parse', args.sha + '^{tree}')
    assert set(ROLES) == set(receipt['homes']) and len(ROLES) == 6
    assert all(digest(bound / name) == sha for name, sha in receipt['bound_test_inputs'].items())
    for role in ROLES:
        root = data(role).resolve()
        assert root.is_relative_to(args.scratch.resolve())
        assert Path(receipt['homes'][role]['installed']).resolve() == root
        assert tree_digest(root / 'capsules') == receipt['capsules_tree_sha256']
        assert digest(root / 'components.json') == receipt['components_sha256']
        assert all(digest(root / 'bin' / name) == sha for name, sha in receipt['binaries'].items())
        assert not (root / 'protected-content').exists(), 'Use a freshly staged six-Home set'
    report = {'candidate_sha': args.sha, 'candidate_tree': receipt['tree'], 'passed': False, 'checks': {}}
    # The existing purchase driver reads its verified listing binding from this file.
    path = EVIDENCE / 'candidate-journey.json'
    with path.open('x') as stream:
        json.dump(report, stream)

    def checkpoint(name, value):
        report['checks'][name] = value
        path.write_text(json.dumps(report, indent=2) + '\n')
        print(name, flush=True)

    with fork() as (tx, endpoints, _, _), contextlib.closing(Homes()) as homes:
        assert rpc(tx, 'web3_clientVersion').startswith('anvil/') and rpc(tx, 'eth_accounts') == []
        channel = create(tx)['channel']
        homes.configure(tx, endpoints, channel)
        assert len(set(homes.dids.values())) == 6
        with contextlib.closing(Browser(bound)) as browser:
            def call(op, role, **fields):
                return browser.call(op, role, optional=True, **fields)

            def register(role):
                return call('register', role, base=f'http://localhost:{homes.web[role]}')

            for role in ROLES[:3]:
                register(role)
            call('prepareMembers', 'custody-a')
            address = call('cardOwner', 'custody-a', cards=[None, {'role':'custody-b'}, {'role':'custody-c'}])['address']

            def enrollment():
                try:
                    return observed()
                except (AssertionError, FileNotFoundError):
                    return None

            checkpoint('enrolled', wait_for(enrollment, 'Pool enrollment incomplete'))
            homes.stop('custody-c')
            pair = ['custody-a', 'custody-b']
            active(homes.gateways, pair)
            wallets = {}
            for role in ROLES[3:]:
                homes.stop(role)
                homes.defaults[role] = {'ELASTOS_DEFAULT_CUSTODY_POOL_ADDRESS': address}
                homes.start(role)
                register(role)
                wallets[role] = call('wallet', role)['address']
                rpc(tx, 'anvil_setBalance', [wallets[role], hex(8 * 10**18)])
            assert len(set(wallets.values())) == 3
            report['disposable_wallet_addresses'] = wallets
            call('connect', 'creator', app='creator')
            issuer = home_command('creator', ['protected-content-config', 'show-runtime-issuer',
                                              '--data-dir', data('creator')])
            key = bytes.fromhex(re.search(r'0x([0-9a-f]{64})', issuer).group(1))
            assets = {}
            for kind, file in (('video', args.video), ('document', args.pdf)):
                active(homes.gateways, pair)
                title = file.stem
                journal = data('creator') / 'protected-content/runtime-mint'
                prior = {p.name for p in journal.glob('*') if HEX_ID.fullmatch(p.name)}
                wallet = creator_wallet_approvals()
                start = int(rpc(tx, 'eth_blockNumber'), 16) + 1
                form = dict(file=str(file), category=kind, title=title, channel=channel)
                # First mint starts with exactly one outage. The second also tests
                # that the same saved PDF survives the one-member wait and Resume.
                saved = None
                if kind == 'document':
                    homes.stop('custody-b')
                    active(homes.gateways, ['custody-a'])
                    saved = call('publish', 'creator', expectCustodySaved=True, **form)
                    drafts = {p.name for p in journal.glob('*') if HEX_ID.fullmatch(p.name)} - prior
                    assert len(drafts) == 1 and saved['can_resume'] and creator_wallet_approvals() == wallet
                    saved_mint = drafts.pop()
                    homes.start('custody-b')
                    active(homes.gateways, pair)
                with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                    publish = (pool.submit(call, 'publish', 'creator', **form) if saved is None
                               else pool.submit(call, 'resumeMint', 'creator'))
                    mint, proof = wait_before_wallet(journal, prior, creator_wallet_approvals, wallet, publish, 600)
                    listed = publish.result()
                assert listed['listed']
                if saved is not None:
                    assert mint == saved_mint == listed['mint_id']
                    assert listed['source_sha256'] == saved['source_sha256'] and not listed['new_attempt']
                record = data('creator') / 'protected-content/runtime-pool-mints' / (mint + '.json')
                verifier = bound / 'scripts/install.sh'
                signed = mint_record(record, key, verifier)
                listing = bound_listing(data('creator'), signed)
                minted = tx_for(tx, wallets['creator'], start, channel)[0]
                signed['listing_binding'] = confirm_mint_event(listing, minted, wallets['creator'])
                signed['confirmed_holders_before_wallet'] = verify_holders(
                    proof, data, storage_evidence(homes.dids, verifier), listing['content_cid'])
                signed['quorum_journal_sha256'] = proof['journal_sha256']
                checkpoint(kind + '_mint', signed)
                link = call('share', 'creator', title=title, mint=mint)['link']
                if kind == 'video':
                    for role in ('buyer', 'nonbuyer'):
                        call('connect', role, app='marketplace', link=link)
                    call('importListing', 'nonbuyer', link=link)
                start = int(rpc(tx, 'eth_blockNumber'), 16) + 1
                call('buy', 'buyer', link=link, title=title, mint=mint, seller=listing['seller_address'])
                purchase = tx_for(tx, wallets['buyer'], start, channel, listing)
                checkpoint(kind + '_purchase', purchase)
                assets[kind] = dict(mint=mint, title=title, link=link, kid=signed['content_access_id'],
                                    listing=listing, proof=proof)

            def open_item(kind, refusal=False):
                item = assets[kind]
                before = call('counts', 'buyer')
                call('libraryOpen', 'buyer', filename=item['title'], category=kind)
                fields = dict(mint=item['mint'], kid=item['kid'], buyer=wallets['buyer'],
                              afterOpen=before['openResponseCount'], afterReads=before['reads'])
                if kind == 'document':
                    return call('reader', 'buyer', **fields)
                return call('inspectPlayer', 'buyer', expect='refusal' if refusal else 'playing', **fields)

            # Exclude all transactions, including unsuccessful or unrelated ones,
            # throughout Creator shutdown, reconnect, subsequent reads and denials.
            height = int(rpc(tx, 'eth_blockNumber'), 16)
            homes.stop('creator')
            assert homes.receipt['shutdown']['creator']['gateway_stopped']
            play = open_item('video')
            assert play['presented_frames'] > 2 and play['successful_reads'] > 0
            checkpoint('creator_offline_playback', play)
            call('closeViewer', 'buyer')
            homes.stop('custody-b')
            homes.start('custody-b')
            homes.start('custody-c')
            repaired = {}
            for kind, item in assets.items():
                cid = item['listing']['content_cid']
                missing = item['proof']['missing']

                def catchup():
                    share = find_share(data('custody-c'), missing, handoff=True)
                    return share if share and held_copy(data('custody-c'), cid) else None

                repaired[kind] = dict(share_sha256=wait_for(catchup, 'Missing recipient share or copy', 180),
                                      content_cid=cid, mint=item['mint'])
            checkpoint('recipient_catchup', repaired)
            homes.stop('custody-a')
            active(homes.gateways, ['custody-b', 'custody-c'])
            fresh = open_item('video')
            assert fresh['viewer_handle_sha256'] != play['viewer_handle_sha256'] and fresh['successful_reads'] > 0
            checkpoint('fresh_buyer_playback', fresh)
            call('closeViewer', 'buyer')
            pdf = open_item('document')
            assert pdf['verified_document_bytes'] > 0 and pdf['page1']['raster_sha256'] != pdf['page2']['raster_sha256']
            checkpoint('fresh_buyer_reader', pdf)
            video = assets['video']
            denied = call('directOwnViewer', 'nonbuyer', mint=video['mint'], link=video['link'], already_imported=True)
            assert denied['entitlement_refused'] and denied['decoded_frames'] == 0
            checkpoint('nonbuyer_refusal', denied)
            homes.stop('custody-b')
            active(homes.gateways, ['custody-c'])
            refused = open_item('video', refusal=True)
            assert refused['denied'] and refused['frames'] == 0 and refused['fresh_successful_reads'] == 0
            checkpoint('two_offline_refusal', refused)
            last = int(rpc(tx, 'eth_blockNumber'), 16)
            assert all(not rpc(tx, 'eth_getBlockByNumber', [hex(n), False])['transactions']
                       for n in range(height + 1, last + 1))
            outstanding = rpc(tx, 'txpool_status')
            assert all(int(outstanding[k], 16) == 0 for k in ('pending', 'queued'))
            checkpoint('transaction_free_catchup', dict(first_height=height, final_height=last))
    report['passed'] = True
    path.write_text(json.dumps(report, indent=2) + '\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fixture-dir', type=Path, required=True, help='Dedicated #660 fixture driver copy')
    parser.add_argument('--scratch', type=Path, required=True, help='Fresh six-Home candidate staging root')
    parser.add_argument('--sha', required=True, help='Full staged candidate commit')
    parser.add_argument('--video', type=Path, required=True)
    parser.add_argument('--pdf', type=Path, required=True)
    args = parser.parse_args()
    if not __debug__:
        parser.error('Run Python with assertions enabled')
    for field in ('fixture_dir', 'scratch', 'video', 'pdf'):
        setattr(args, field, getattr(args, field).resolve(strict=True))
    if any(not path.is_file() or not path.is_relative_to(args.scratch) for path in (args.video, args.pdf)):
        parser.error('Both test media must be regular files inside the isolated staging root')
    os.umask(0o077)
    os.environ['ELASTOS_WCI690_REPO'] = str(Path(__file__).resolve().parents[1])
    os.environ['ELASTOS_WCI690_SCRATCH'] = str(args.scratch)
    sys.path.insert(0, str(args.fixture_dir))
    run(args)


if __name__ == '__main__':
    main()
