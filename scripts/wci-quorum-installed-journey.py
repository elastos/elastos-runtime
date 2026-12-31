#!/usr/bin/env python3
"""Run #690 on six fresh installations staged by the #660 Playwright/Anvil fixture.

Stage the candidate with candidate_stage.py build SHA and candidate_stage.py stage SHA
in a dedicated fixture copy. Supply its directory and fresh staging root below.
The fixture owns the ephemeral fork, browser and Home processes. Stage each scenario
in its own directory. The portable result is wci-quorum-proof.json. The staging
receipt or --fixture-inputs supplies fixture_files_sha256 (relative driver names),
media_sha256 (video and pdf), and fixture_tools (tool name to path and sha256).
The viewer driver must report the open and first read request times for each
playback, and support sampleFailover phases "before" and "after" so that the
owner shutdown occurs between its buffer sample and its subsequent reads.
"""
import argparse
import concurrent.futures
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

from wci_quorum_evidence import (
    HEX_ID, bound_fixture_inputs, check_mint_pool, enrolled_pool, failover_read, file_hash, find_share, fresh_playback, held_copy, local_pins,
    manifest_settings_hash, promoted_owner_charge, recipient_slot, retained_delivery,
    verified_member_copies, wait_before_wallet,
)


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


def process_tree_contains(pid, executable):
    rows = subprocess.check_output(['ps', '-axo', 'pid=,ppid=,comm='], text=True)
    tree = {}
    for line in rows.splitlines():
        fields = line.strip().split(None, 2)
        if len(fields) == 3:
            tree[int(fields[0])] = (int(fields[1]), fields[2])
    for candidate, (_, command) in tree.items():
        current = candidate
        visited = set()
        while current in tree and current not in visited:
            if current == pid:
                # Linux comm can be truncated. procfs retains the real executable.
                actual = Path('/proc') / str(candidate) / 'exe' if sys.platform == 'linux' else Path(command)
                try:
                    if actual.is_absolute() and actual.samefile(executable):
                        return True
                except (FileNotFoundError, PermissionError):
                    pass
                break
            visited.add(current)
            current = tree[current][0]
    return False


def run(args):
    from bound_listing import bound_listing, confirm_mint_event
    from campaign import Browser, mint_record, tx_for
    from candidate_stage import ROLES, SCRATCH, EVIDENCE, data, digest, git, tree_digest
    from channel_preflight import create
    from fork_fixture import ANVIL, fork, rpc
    from member_enrollment import observed
    from replica_observation import verify_signed
    from six_homes import Homes, run as home_command

    assert re.fullmatch('[0-9a-f]{40}', args.sha) and git('rev-parse', 'HEAD') == args.sha
    assert not git('status', '--porcelain'), 'Use the clean staged candidate'
    bound = SCRATCH / 'bound-source' / args.sha
    receipt = json.loads((EVIDENCE / 'candidate-staging.json').read_bytes())
    assert receipt['source'] == args.sha and receipt['tree'] == git('rev-parse', args.sha + '^{tree}')
    assert list(ROLES) == ['custody-a', 'custody-b', 'custody-c', 'creator', 'buyer', 'nonbuyer']
    assert set(ROLES) == set(receipt['homes'])
    assert EVIDENCE.resolve() == args.fixture_dir and SCRATCH.resolve() == args.scratch
    for name, value in args.inputs.items():
        if name in receipt:
            assert receipt[name] == value, 'Alternate inputs conflict with the staging receipt'
    creator = 'creator' if args.scenario == 'separate-outage' else 'custody-a'
    full_pool = args.scenario == 'owner-full'
    pair = ROLES[:3] if full_pool else ROLES[:2]
    media = {'video':args.video, 'pdf':args.pdf}

    def provenance(final_manifests=None):
        assert git('rev-parse', 'HEAD') == args.sha and not git('status', '--porcelain')
        repo = Path(__file__).resolve().parents[1]
        checked_inputs = {}
        for name in receipt['bound_test_inputs']:
            assert name.startswith('scripts/') and '..' not in Path(name).parts
            committed = subprocess.check_output(['git', '-C', repo, 'show', args.sha + ':' + name])
            checked_inputs[name] = hashlib.sha256(committed).hexdigest()
            assert checked_inputs[name] == receipt['bound_test_inputs'][name] == digest(bound / name)
        for name in ('scripts/wci-quorum-installed-journey.py', 'scripts/wci_quorum_evidence.py'):
            checked_inputs[name] = file_hash(repo / name)
            committed = subprocess.check_output(['git', '-C', repo, 'show', args.sha + ':' + name])
            assert checked_inputs[name] == hashlib.sha256(committed).hexdigest()
        assert {'scripts/install.sh', 'scripts/product-smoke-browser.mjs'} <= checked_inputs.keys()
        fixtures = bound_fixture_inputs(EVIDENCE, args.inputs, media)
        executing_python = (Path('/proc/self/exe') if sys.platform == 'linux' else
                            Path(subprocess.check_output(['ps', '-p', str(os.getpid()), '-o', 'comm='],
                                                         text=True).strip()))
        fixtures['tools_sha256']['running_python'] = file_hash(executing_python)
        assert Path(args.inputs['fixture_tools']['anvil']['path']).samefile(ANVIL)
        binaries = receipt['binaries']
        assert {'elastos', 'custody-provider', 'ipfs-provider', 'kubo'} <= binaries.keys()
        assert all(re.fullmatch('[a-zA-Z0-9_-]+', name) for name in binaries)
        installed_tools = {}
        settings = set()
        for role in ROLES:
            root = data(role).resolve()
            assert root.is_relative_to(args.scratch.resolve())
            assert Path(receipt['homes'][role]['installed']).resolve() == root
            if (root / 'tools').is_dir():
                installed_tools[role] = tree_digest(root / 'tools')
            assert tree_digest(root / 'capsules') == receipt['capsules_tree_sha256']
            manifest = (root / 'components.json').read_bytes()
            raw_hash = hashlib.sha256(manifest).hexdigest()
            if final_manifests is None:
                assert raw_hash == receipt['components_sha256']
            else:
                final_manifests[role] = raw_hash
            settings.add(manifest_settings_hash(manifest))
            assert all(digest(root / 'bin' / name) == sha for name, sha in binaries.items())
        assert len(set(installed_tools.values())) <= 1 and len(installed_tools) in (0, 6)
        assert len(settings) == 1
        return dict(**fixtures, components_settings_sha256=settings.pop(), source_inputs_sha256=checked_inputs, binaries_sha256=binaries,
                    installed_tools_sha256=installed_tools,
                    components_sha256=receipt['components_sha256'], capsules_sha256=receipt['capsules_tree_sha256'])

    baseline = provenance()
    for role in ROLES:
        assert not (data(role) / 'protected-content').exists(), 'Use a freshly staged six-Home set'
    journeys = {'video': args.video}
    if not args.video_only:
        journeys['document'] = args.pdf
    report = dict(candidate_sha=args.sha, candidate_tree=receipt['tree'], scenario=args.scenario,
                  journeys=list(journeys), provenance=baseline, passed=False, checks={})
    # The private purchase driver consumes disposable addresses and the listing
    # binding. Only selected public proof fields enter the portable receipt.
    handoff = EVIDENCE / 'candidate-journey.json'
    private = {'checks': {}}
    path = EVIDENCE / 'wci-quorum-proof.json'
    with path.open('x') as stream:
        json.dump(report, stream)

    def checkpoint(name, value):
        report['checks'][name] = value
        path.write_text(json.dumps(report, indent=2) + '\n')
        print(name, flush=True)

    def approval_ids(role=creator):
        state = data(role) / 'ElastOS/SystemServices/Wallet/wallet-state.json'
        return {row['request_id'] for row in json.loads(state.read_bytes())['approval_requests']}

    verifier = bound / 'scripts/install.sh'
    namespace = {'__name__':'fixture_verify'}
    source = verifier.read_text().split("<<'PY_ED25519'\n", 1)[1].split('\nPY_ED25519\n', 1)[0]
    exec(compile(source, '<bound signature verifier>', 'exec'), namespace)

    def signature(value, did, domain):
        verify_signed(namespace, value, did, domain)

    with contextlib.ExitStack() as stack:
        with handoff.open('x') as stream:
            json.dump(private, stream)
        stack.callback(handoff.unlink, missing_ok=True)
        tx, endpoints, upstream, anvil = stack.enter_context(fork())
        def tool(name):
            return Path(args.inputs['fixture_tools'][name]['path'])

        assert process_tree_contains(anvil.pid, tool('anvil')), 'Fork uses another Anvil executable'
        assert tool('node').samefile(shutil.which('node')), 'Channel setup resolves another Node executable'
        fork_block = upstream.clock_receipt
        assert re.fullmatch('0x[0-9a-fA-F]{64}', fork_block['fork_hash'])
        report['fork'] = dict(chain_id=int(rpc(tx, 'eth_chainId'), 16), block=fork_block['fork_block'],
                              block_hash=fork_block['fork_hash'])
        homes = stack.enter_context(contextlib.closing(Homes()))
        assert rpc(tx, 'web3_clientVersion').startswith('anvil/') and rpc(tx, 'eth_accounts') == []
        channel = create(tx)['channel']
        homes.configure(tx, endpoints, channel)
        assert len(set(homes.dids.values())) == 6
        with contextlib.closing(Browser(bound)) as browser:
            for program in ('node', 'chromium'):
                wait_for(lambda: process_tree_contains(browser.proc.pid, tool(program)),
                         'Browser driver started a different ' + program, 30)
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

            enrolled = wait_for(enrollment, 'Pool enrollment incomplete')
            pool_fingerprint, config_hash = enrolled_pool(
                data('custody-a'), enrolled['owner_descriptor_sha256'], namespace['verify_ed25519'])
            checkpoint('enrolled', dict(descriptor_sha256=enrolled['owner_descriptor_sha256'], members=ROLES[:3],
                                        pool_fingerprint=pool_fingerprint, configuration_fingerprint=config_hash))
            if not full_pool:
                homes.stop('custody-c')
            active(homes.gateways, pair)
            clients = (creator, 'buyer', 'nonbuyer')
            for role in clients:
                homes.stop(role)
                homes.defaults.setdefault(role, {})['ELASTOS_DEFAULT_CUSTODY_POOL_ADDRESS'] = address
                homes.start(role)
                if role not in ROLES[:3]:
                    register(role)
            if creator == 'custody-a':
                restarted = wait_for(enrollment, 'Owner enrollment unavailable after restart')
                assert restarted['owner_descriptor_sha256'] == enrolled['owner_descriptor_sha256']
            wallets = {}
            for role in clients:
                wallets[role] = call('wallet', role)['address']
                rpc(tx, 'anvil_setBalance', [wallets[role], hex(8 * 10**18)])
            assert len(set(wallets.values())) == 3
            private['disposable_wallet_addresses'] = wallets
            if creator == 'custody-a':
                call('prepareMetadata', creator)
            else:
                call('connect', creator, app='creator')
            issuer = home_command(creator, ['protected-content-config', 'show-runtime-issuer',
                                             '--data-dir', data(creator)])
            key = bytes.fromhex(re.search(r'0x([0-9a-f]{64})', issuer).group(1))
            assets = {}
            for kind, file in journeys.items():
                active(homes.gateways, pair)
                title = file.stem
                journal = data(creator) / 'protected-content/runtime-mint'
                prior = {p.name for p in journal.glob('*') if HEX_ID.fullmatch(p.name)}
                receipt_log = data(creator) / 'ElastOS/SystemServices/Content/availability-receipts.jsonl'
                receipt_offset = receipt_log.stat().st_size if receipt_log.is_file() else 0
                wallet = approval_ids()
                start = int(rpc(tx, 'eth_blockNumber'), 16) + 1
                form = dict(file=str(file), category=kind, title=title, channel=channel)
                # First mint starts with exactly one outage. The second also tests
                # that the same saved PDF survives the one-member wait and Resume.
                saved = None
                if kind == 'document' and not full_pool:
                    homes.stop('custody-b')
                    active(homes.gateways, ['custody-a'])
                    saved = call('publish', creator, expectCustodySaved=True, **form)
                    drafts = {p.name for p in journal.glob('*') if HEX_ID.fullmatch(p.name)} - prior
                    assert len(drafts) == 1 and saved['can_resume'] and approval_ids() == wallet
                    saved_mint = drafts.pop()
                    homes.start('custody-b')
                    active(homes.gateways, pair)
                with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                    publish = (pool.submit(call, 'publish', creator, **form) if saved is None
                               else pool.submit(call, 'resumeMint', creator))
                    mint, proof = wait_before_wallet(journal, prior, approval_ids, wallet, publish, 600, full_pool=full_pool)
                    listed = publish.result()
                assert listed['listed']
                if saved is not None:
                    assert mint == saved_mint == listed['mint_id']
                    assert listed['source_sha256'] == saved['source_sha256'] and not listed['new_attempt']
                record = data(creator) / 'protected-content/runtime-pool-mints' / (mint + '.json')
                signed = mint_record(record, key, verifier)
                check_mint_pool(record, signed['signed_v2_record_sha256'], pool_fingerprint, key, namespace['verify_ed25519'])
                listing = bound_listing(data(creator), signed)
                minted = tx_for(tx, wallets[creator], start, channel)[0]
                signed['listing_binding'] = confirm_mint_event(listing, minted, wallets[creator])
                if full_pool:
                    wait_for(lambda: promoted_owner_charge(data(creator), listing['content_cid'], homes.dids[creator],
                                                           pool_fingerprint), 'Owner custody copy awaits listing promotion', 180)
                copies = verified_member_copies(proof, data, listing['content_cid'], creator,
                                                homes.dids, signature, pool_fingerprint=pool_fingerprint,
                                                creator_receipt_offset=receipt_offset)
                deliveries = {}
                if not full_pool:
                    for role in pair:
                        ticket, provision = retained_delivery(
                            data(role), listing['content_cid'], proof['missing'], copies[role]['node_sha256'],
                            signed['signed_v2_record_sha256'], key, namespace['verify_ed25519'])
                        deliveries[ticket] = provision
                    assert len(deliveries) == len(pair)
                private['checks'][kind + '_mint'] = signed
                handoff.write_text(json.dumps(private))
                checkpoint(kind + '_mint', dict(mint_id=mint, creator_role=creator,
                           custody_homes_online=pair, holders_before_wallet={role:row['node_sha256'] for role, row in copies.items()},
                           copies_verified_after_listing=copies,
                           signed_mint_sha256=signed['signed_v2_record_sha256'],
                           journal_sha256=proof['journal_sha256'], mint_transaction=minted['hash']))
                link = call('share', creator, title=title, mint=mint)['link']
                if kind == 'video':
                    for role in ('buyer', 'nonbuyer'):
                        call('connect', role, app='marketplace', link=link)
                    call('importListing', 'nonbuyer', link=link)
                recover = args.recover_payment and kind == 'video'
                if recover:
                    previous_approvals = approval_ids('buyer')
                start = int(rpc(tx, 'eth_blockNumber'), 16) + 1
                bought = call('buy', 'buyer', link=link, title=title, mint=mint,
                              seller=listing['seller_address'], recoverPayment=recover)
                purchase = tx_for(tx, wallets['buyer'], start, channel, listing)
                if recover:
                    assert bought['marketplace_reopened'] and bought['continued_same_request']
                    assert bought['same_mint'] == mint and bought['approval_in_this_call']
                    added = approval_ids('buyer') - previous_approvals
                    assert len(added) == 1, 'Recovery must keep exactly one Wallet request'
                    request_hash = hashlib.sha256(added.pop().encode()).hexdigest()
                    assert bought['approval_request_sha256'] == request_hash
                    assert bought['confirmed_transaction_hash'].lower() == purchase[0]['hash'].lower()
                    checkpoint('payment_recovery', dict(
                        mint_id=mint, marketplace_reopened=True, continued_same_request=True,
                        approval_request_sha256=request_hash, wallet_requests=1,
                        confirmed_purchases=len(purchase), transaction=purchase[0]['hash']))
                checkpoint(kind + '_purchase', dict(mint_id=mint, transaction=purchase[0]['hash']))
                assets[kind] = dict(mint=mint, title=title, link=link, kid=signed['content_access_id'],
                                    listing=listing, proof=proof, deliveries=deliveries)

            def open_item(kind, refusal=False):
                item = assets[kind]
                before = call('counts', 'buyer')
                started_ms = time.time_ns() // 1_000_000
                call('libraryOpen', 'buyer', filename=item['title'], category=kind)
                fields = dict(mint=item['mint'], kid=item['kid'], buyer=wallets['buyer'],
                              afterOpen=before['openResponseCount'], afterReads=before['reads'], openStartedAt=started_ms)
                if kind == 'document':
                    return call('reader', 'buyer', **fields)
                play = call('inspectPlayer', 'buyer', expect='refusal' if refusal else 'playing', **fields)
                if not refusal:
                    fresh_playback(play, item['mint'], started_ms)
                return play

            # Exclude all transactions, including unsuccessful or unrelated ones,
            # throughout Creator shutdown, reconnect, subsequent reads and denials.
            height = int(rpc(tx, 'eth_blockNumber'), 16)
            if creator == 'creator':
                homes.stop(creator)
            play = open_item('video')
            assert play['presented_frames'] > 2 and play['successful_reads'] > 0
            checkpoint('initial_playback', dict(creator_online=creator in homes.gateways,
                       presented_frames=play['presented_frames'], reads=play['successful_reads'],
                       audio_decoded_bytes=play.get('audio_decoded_bytes', 0),
                       audio_peak=play.get('audio_max_peak', play.get('audio_peak', 0)),
                       audio_rms=play.get('audio_rms', 0),
                       audio_context_state=play.get('audio_context_state'),
                       viewer_sha256=play['viewer_handle_sha256']))
            if full_pool:
                video = assets['video']
                scope = dict(mint=video['mint'], handle=play['viewer_handle_sha256'])
                before = call('sampleFailover', 'buyer', phase='before', **scope)
                homes.stop(creator)
                stopped_ms = time.time_ns() // 1_000_000
                assert homes.receipt['shutdown'][creator]['gateway_stopped']
                active(homes.gateways, ['custody-b', 'custody-c'])
                after = call('sampleFailover', 'buyer', phase='after', before=before, stoppedAt=stopped_ms, **scope)
                read = failover_read(before, after, video['mint'], scope['handle'], stopped_ms)
                checkpoint('active_buyer_failover', dict(
                    viewer_sha256=scope['handle'], mint=scope['mint'], old_buffer_end=before['old_buffer_end'],
                    playback_time=after['after']['time'], presented_frames=after['after']['presented_frames'],
                    audio_decoded_bytes=after['after'].get('audio_decoded_bytes', 0),
                    audio_peak=after['after'].get('audio_max_peak', after['after'].get('audio_peak', 0)),
                    audio_rms=after['after'].get('audio_rms', 0),
                    prior_max_segment=before['prior_max_segment'], new_segment=read['segment_index'],
                    stopped_at=stopped_ms, read_requested_at=read['requested_at'], read_bytes=read['read_bytes']))
            call('closeViewer', 'buyer')
            if creator in homes.gateways:
                homes.stop(creator)
            assert homes.receipt['shutdown'][creator]['gateway_stopped']
            if not full_pool:
                # When A is Creator, only B remains. Restore C before any buyer read.
                active(homes.gateways, ['custody-b'] if creator == 'custody-a' else pair)
                homes.stop('custody-b')
                homes.start('custody-b')
                homes.start('custody-c')
                repaired = {}
                for kind, item in assets.items():
                    cid = item['listing']['content_cid']
                    cids = [item['listing']['listing_cid'], cid]
                    recipient = data('custody-c')
                    missing = item['proof']['missing']
                    slot = recipient_slot(recipient, pool_fingerprint, config_hash, key, item['kid'], missing['key'])

                    def catchup():
                        share = find_share(recipient, missing, item['deliveries'], slot)
                        if share and all(held_copy(recipient, c, homes.dids[creator], pool_fingerprint) for c in cids):
                            return share if local_pins(recipient, cids) else None
                        return None

                    repaired[kind] = dict(share_sha256=wait_for(catchup, 'Missing recipient delivery or local pins', 180),
                                          member='custody-c', listing_cid=cids[0], content_cid=cid,
                                          verified_recursive_pins=cids, mint=item['mint'])
                checkpoint('recipient_catchup', repaired)
            if 'custody-a' in homes.gateways:
                homes.stop('custody-a')
            active(homes.gateways, ['custody-b', 'custody-c'])
            fresh = open_item('video')
            assert fresh['viewer_handle_sha256'] != play['viewer_handle_sha256'] and fresh['successful_reads'] > 0
            checkpoint('fresh_buyer_playback', dict(viewer_sha256=fresh['viewer_handle_sha256'],
                       reads=fresh['successful_reads'], presented_frames=fresh['presented_frames'],
                       open_requested_at=fresh['open_requested_at'], first_read_requested_at=fresh['first_read_requested_at']))
            call('closeViewer', 'buyer')
            if 'document' in assets:
                pdf = open_item('document')
                assert pdf['verified_document_bytes'] > 0 and pdf['page1']['raster_sha256'] != pdf['page2']['raster_sha256']
                checkpoint('fresh_buyer_reader', dict(verified_bytes=pdf['verified_document_bytes'],
                           page_hashes=[pdf[key]['raster_sha256'] for key in ('page1', 'page2')]))
            video = assets['video']
            denied = call('directOwnViewer', 'nonbuyer', mint=video['mint'], link=video['link'], already_imported=True)
            assert denied['entitlement_refused'] and denied['decoded_frames'] == 0
            checkpoint('nonbuyer_refusal', dict(denied=True, frames=0))
            homes.stop('custody-b')
            active(homes.gateways, ['custody-c'])
            refused = open_item('video', refusal=True)
            assert refused['denied'] and refused['frames'] == 0 and refused['fresh_successful_reads'] == 0
            checkpoint('two_offline_refusal', dict(online=['custody-c'], denied=True, frames=0, reads=0))
            last = int(rpc(tx, 'eth_blockNumber'), 16)
            assert all(not rpc(tx, 'eth_getBlockByNumber', [hex(n), False])['transactions']
                       for n in range(height + 1, last + 1))
            outstanding = rpc(tx, 'txpool_status')
            assert all(int(outstanding[k], 16) == 0 for k in ('pending', 'queued'))
            checkpoint('transaction_free_catchup', dict(first_height=height, final_height=last))
    final_manifests = {}
    assert provenance(final_manifests) == baseline, 'Trial inputs or installed settings changed during execution'
    report['final_components_sha256'] = final_manifests
    report['passed'] = True
    path.write_text(json.dumps(report, indent=2) + '\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fixture-dir', type=Path, required=True, help='Dedicated #660 fixture driver copy')
    parser.add_argument('--fixture-inputs', type=Path, help='Fixture, media and tool hash manifest when staged separately')
    parser.add_argument('--scratch', type=Path, required=True, help='Fresh six-Home candidate staging root')
    parser.add_argument('--scenario', choices=('separate-outage', 'owner-outage', 'owner-full'),
                        default='separate-outage', help='Use a new six-Home staging root for each run')
    parser.add_argument('--sha', required=True, help='Full staged candidate commit')
    parser.add_argument('--video', type=Path, required=True)
    parser.add_argument('--video-only', action='store_true',
                        help='Run one video journey including the custody and refusal checks. The default also tests PDF.')
    parser.add_argument('--recover-payment', action='store_true',
                        help='Close Marketplace during the pending video purchase and continue it after reopening.')
    parser.add_argument('--pdf', type=Path, required=True)
    args = parser.parse_args()
    if not __debug__:
        parser.error('Run Python with assertions enabled')
    for field in ('fixture_dir', 'scratch', 'video', 'pdf'):
        setattr(args, field, getattr(args, field).resolve(strict=True))
    if any(not path.is_file() or not path.is_relative_to(args.scratch) for path in (args.video, args.pdf)):
        parser.error('Both test media must be regular files inside the isolated staging root')
    os.umask(0o077)
    if args.fixture_inputs:
        inputs = json.loads(args.fixture_inputs.read_bytes())
    else:
        inputs = json.loads((args.fixture_dir / 'candidate-staging.json').read_bytes())
    args.inputs = {k:inputs[k] for k in ('fixture_files_sha256', 'media_sha256', 'fixture_tools')}
    bound_fixture_inputs(args.fixture_dir, args.inputs, {'video':args.video, 'pdf':args.pdf})
    os.environ['ELASTOS_WCI690_REPO'] = str(Path(__file__).resolve().parents[1])
    os.environ['ELASTOS_WCI690_SCRATCH'] = str(args.scratch)
    sys.path.insert(0, str(args.fixture_dir))
    run(args)


if __name__ == '__main__':
    main()
