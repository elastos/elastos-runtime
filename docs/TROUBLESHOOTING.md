# Troubleshooting

Known symptoms, their causes and the fix. Each section starts with the log line
or screen state a person sees first. Add a section when a problem took real
effort to diagnose.

## Collaboration network and Carrier

Background: [collaboration network profile](COLLABORATION_NETWORK_PROFILE.md)
and [Carrier](CARRIER.md).

### `Carrier provider connect failed ticket_index=0 error=connect timed out`

A Home logs this when it cannot reach the Community bootstrap Runtime at the
address recorded in its network file. The release availability contract keeps
connected Homes exchanging Community messages and catch-up. A Home that starts
or restarts cannot join Community. Discovery and new contact requests stop.
New Direct messages show **Sending**, retry for up to 24 hours, then show
**Expired**. Each Home keeps the messages it already received.

See [Community availability](COLLABORATION_NETWORK_PROFILE.md#availability)
for the node's role and the behavior while it is unreachable.

1. Read the bootstrap address from the network file. `profile_chain_base64`
   holds the signed profile; its `bootstrap_peers` carry a connect ticket that
   lists `"Ip":"<address>:<port>"`.
2. Compare it with the bootstrap Runtime's log line
   `carrier: isolated <did> (port <port>)` and with
   `lsof -nP -iUDP | grep elastos`.
3. Match them:
   - The port differs: run
     `elastos config set carrier_bind_addr 0.0.0.0:<port from the file>` on the
     bootstrap Runtime.
   - It listens on `127.0.0.1` while the file names a LAN or public address:
     bind `0.0.0.0:<port>` instead. `127.0.0.1` answers only on the same
     machine.
   - Two Runtimes on one machine compete for the default port `4433`: give the
     other Runtime its own `carrier_bind_addr`, and start the bootstrap
     Runtime first.
   - The machine's address itself changed: generate the next signed revision
     with `elastos collaboration-config generate-revision` from a fresh
     bootstrap receipt, and give every Home the new file (a release for the
     public network).
4. Restart the bootstrap Runtime, then the other Homes. The timeout lines stop
   once the Home connects.

Prevention: pin the bootstrap Runtime's `carrier_bind_addr` before exporting
its bootstrap receipt. See the tip in the
[collaboration network profile](COLLABORATION_NETWORK_PROFILE.md).

### `Configured Carrier listener could not start … Failed to bind requested Carrier address`

Another process holds that address, often a second Runtime on the same machine
pinned to the same port. Give each Runtime its own port with
`elastos config set carrier_bind_addr`. Settings live in each Home's own
`config.toml`, so set a second Home's port with that Home's `HOME` or
`XDG_DATA_HOME`.

### One Home shows Community Live but exchanges no Chat messages

Other Homes' Community messages never appear on this Home, and its own never
reach them, although Chat shows Community as **Live**. The Home is the network's
bootstrap: its Carrier node ID is the `node_id` in the head profile's
`bootstrap_peers`. Runtime keeps a bootstrap to Discovery only, so participants
refuse Chat to and from it (the refusal logs at debug: `Community bootstrap
endpoints carry discovery metadata only`). This happens when a test network
was created from a person's own Home. Progress on letting participants serve
as bootstrap: [#324](https://github.com/elastos/elastos-runtime/issues/324).

To confirm, compare the Home's `carrier: isolated <did> (port <port>)` log
line, whose did:key encodes the node ID, with the `node_id` in the network
file's last `profile_chain_base64` entry.

To make every person's Home a participant, give the network a separate
bootstrap Runtime without people, as the release does:

1. Install another Runtime with its own data root and Carrier port
   (`elastos config set carrier_bind_addr 0.0.0.0:<port>`), on the same
   network file, and start it.
2. Export its receipt with `elastos collaboration-config
   export-local-bootstrap-receipt`, then sign the next revision with the
   network's authority key (`generate-revision`) and `verify` it. See
   [operator provisioning](COLLABORATION_NETWORK_PROFILE.md#operator-provisioning).
3. Stop every Home. A release delivers the revision to installed Homes through
   update. Source-home setup only installs a network file where none exists,
   so on source Homes keep a copy of the current file and replace it,
   owner-only, with the new revision.
4. Start the new bootstrap Runtime first, then the other Homes. Each Home's
   accepted-head marker under `collaboration/config` then shows the new
   revision; a Home never returns to an earlier one.

### Community is live but older posts are missing

**Live** means your Home can exchange new posts. When you open Community,
your Home checks for earlier posts with other online members. It also checks
when another member comes online. If you want to take part in recovery, choose
to show yourself in Community. Your Home uses your signed presence for this
request. Direct messages stay separate.

Each Home can share up to 30 days of signed Community posts. It keeps at most
200 originals in 1 MiB, so a busy group can cover less time. Older Homes can
share only the last 24 hours. The posts you see in Chat can go back further
than the originals your Home can share.

If Chat says some posts may be missing, you can keep chatting. Leave your
Home online so it can try other members as they return. Recovery needs at
least one member who still has the signed original.

### Community reconnects after a local link failure

Runtime uses one local health observation for repair and the Community status
in Chat, System and the command line. Failed bootstrap joins, an ended receive task and failed health
queries put Home in **Reconnecting to Community…**, even when Carrier remembers
a neighbour. Home retains its messages and draft, and resumes sending when
local health succeeds again.

The existing bootstrap check runs once a second. A sustained local failure
starts a topic rejoin after a minute. Continued failure starts gossip actor
replacement, with increasing rest between attempts. The rest reaches fifteen
minutes and repair continues for the life of the Home. Runtime releases the
old receive tasks, gossip actor and its owned address lookup at replacement.
Failure logs keep a bounded reason when it changes and once a minute while
that reason continues. A failed first join keeps Home running in Reconnecting.
If the local topic is absent, the paced repair restores it. Incoming and
outgoing failure logs use the same change and minute rule. While a check runs,
status says **Reconnecting to Community…**. A future-check countdown rounds up to
a whole second.

A later repair can restore a missing topic after an earlier attempt failed.
Topic health clears the pending state when the subscription exists again.
A bootstrap Runtime restores its own missing topic with paced joins and keeps
its actor, so existing Home links stay active.

The command line's known-peer count covers all Carrier topics. Community
status uses its own topic. A peer count is local evidence. A neighbour can remain remembered while a
node silently stops carrying messages and every local operation succeeds.
This condition remains outside automatic detection by these local checks.

Startup logs name each setup stage. A configured network and conversation
grant start collaboration independently of browser sign-in. The **no Profile
is ready yet** line names a separate condition: Home needs a stored active
passkey principal and protected Profile authority before it can register that
person's delivery context. Creating or restoring a Profile supplies that
state; Community join continues while the Profile count is zero. A network
without its conversation grant logs that it waits for its network authority.
An isolated Home starts no Community worker.

### `discovery relay outbox delivery failed … discovery advertisement is not active`

This debug line means a queued contact request or decision names a Discovery
advertisement that the relay no longer holds, for example after the bootstrap
Runtime restarted. The outbox keeps retrying on later passes and stops
resending a request once its advertisement expires. It does not make Discovery
unavailable.
