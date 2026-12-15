# Bus v2 shared interface draft

Status: DRAFT for #181. Not frozen. The freeze gate stays in #463.
Both teams review and pin this draft by its commit. Changes land as further
commits on this branch, so each review names the commit it read.

The draft is WIT plus this note. It changes no Runtime code, no manifest code
and no digest. Bus v1 (`elastos/wit/elastos-bus-v1.wit`) is unchanged.

## Layout and versions

- One WIT package, `elastos:bus@2.0.0`, in `elastos/wit/bus-v2/`, one file per
  main interface and one file for the worlds. `surface.wit` also holds the
  type-only `surface-types` interface.
- The package keeps `2.0.0` because the fork-shipped interfaces already pin
  that package version. The proposed interfaces use the feature gate below;
  the package version does not mark them as shipped.
- Each interface carries its own version gate. Shipped interfaces say
  `@since(version = 2.0.0)`. Proposed interfaces and their items say
  `@unstable(feature = bus-v2-proposed)`, so a toolchain leaves them out unless
  that feature is switched on. From fork pin `75864039`, `2.0.0` is never
  mutated in place. An addition needs a version bump. A change to an existing
  record, variant or enum needs a new interface or package version, because
  WIT cannot gate one case.
- The fork keeps `elastos_bus_v2_wit_sha256` until #463. The compatibility
  check below lands before that digest is replaced. A manifest names the world
  and the package version; a review pins the commit.
- This draft keeps one package name. The planned `elastos:ui` split is recorded
  below and is not in these files.

## Interfaces

"Shipped" means shipped in the ElastOS fork Runtime (`spike/agent-host` at
`75864039`, file `elastos/wit-bus-v2/elastos-bus-v2.wit`). Upstream develop
ships Bus v1 only.

| Interface | File | Status | Version | What it does |
| --- | --- | --- | --- | --- |
| types | types.wit | shipped | 2.0.0 | Shared types: errors, string grant id, 12-case event |
| runtime | runtime.wit | shipped | 2.0.0 | Launch facts |
| identity | identity.wit | shipped | 2.0.0 | Caller facts |
| capabilities | capabilities.wit | shipped | 2.0.0 | Ask for a grant; returns a string id |
| providers | providers.wit | shipped | 2.0.0 | Generic invoke with byte streams; v2 guests may only `read` |
| clock | clock.wit | shipped | 2.0.0 | Monotonic guest time and sleep |
| random | random.wit | shipped | 2.0.0 | Random bytes, at most 65,536 per call |
| ui | ui.wit | shipped | 2.0.0 | Typed document, declared actions, composer, tabs, confirmation and choice |
| lifecycle | lifecycle.wit | shipped | 2.0.0 | Resident loop over an event stream |
| world product-capsule-v2 | worlds.wit | shipped | 2.0.0 | The shipped app world |
| handles | handles.wit | proposed | gate | Grant and person as host-side handles (points a and c) |
| files | files.wit | proposed | gate | Typed file calls on a rel-name; ranged reads and revision guards |
| reach | reach.wit | proposed | gate | Reach a person handle or a service with send and a channel (point c) |
| surface-types | surface.wit | proposed | gate | Text spans only; imports no interfaces |
| surface | surface.wit | proposed | gate | Typed document, buttons and one text entry (point b) |
| input | input.wit | proposed | gate | Typed press and entry; save uses a write grant and a document revision guard (point b) |
| resident | resident.wit | proposed | gate | lifecycle with typed input and handle-keyed revokes |
| world product-capsule-v2-proposed | worlds.wit | proposed | gate | The world the proposals add up to |

Removed: `credentials` and its `presented` stub. No app used it. Our fork's
Runtime already refuses a guest that imports it
(`v2_refuses_the_removed_credentials_interface`,
`elastos/crates/elastos-server/src/component.rs`).

The shipped files match fork `75864039` item for item. `types.event` has 12
cases, and `ui` includes declared actions, a composer, tabs, confirmation and
choice. A variant case cannot be feature-gated, so those cases are part of
`@since(version = 2.0.0)`. Proposed `surface` and `input` stay the handle-based
successor.

The proposed world uses `surface-types.span` and imports no `ui` interface,
including through its other imports. The shipped `ui` keeps its own span type.

`random.fill` accepts lengths from 0 to 65,536 bytes inclusive. A larger request
traps; the function has no error result. `clock` is monotonic guest time in
milliseconds, rather than wall time or a Unix timestamp. In the pinned fork,
it starts at zero and advances to the greater of its current value and the
`sleep-until-ms` deadline. Both clock calls use that same time base.
These are the shipped host semantics in `component.rs:3921-3932`,
`component.rs:3956-4035`, `component.rs:4038-4085` and
`fuel_bucket.rs:81,101,190-201`, under
`elastos/crates/elastos-compute/src/providers/` at the fork commit named above.
`grant.expires-at-ms` is Unix wall-clock milliseconds and is informational.
The guest clock stays a separate monotonic clock.

## Our position on the four freeze points

Evidence paths are in the ElastOS fork (`Elacity/elastos-agent-host-spike`).

### (a) Host-side permission handles

Position: adopt `handles.grant` before the freeze, and remove string grant ids
from every capsule-facing call and event. A revoke event names the grant by a
key that carries no authority.

Evidence: our host already keeps one grant book per running instance and closes
it on stop, so only the wire still uses a string. See `GrantBook` in
`elastos/crates/elastos-compute/src/providers/bus2_ui.rs`, and `begin_grant` and
`finish_grant` in `elastos/crates/elastos-compute/src/providers/component.rs`.
Tests in that file:
- `forgetting_an_instance_takes_its_entry_and_principal_away`
- `hold_refuses_a_revoked_id_and_a_closed_book`
- `revoke_all_includes_a_grant_recorded_while_it_waits`
- `a_real_revoke_during_a_request_refuses_the_new_grant`

Not built yet: the handle as a WIT resource in our host.

### (b) Typed user-input authorization

Position: input reaches the guest typed, as a press or an entered text, each
naming the frame revision. The Runtime delivers it only when all of these hold:
the instance's own person acted on the Runtime-owned surface, the revision is
current, the frame declared the action, and the input has not been delivered
before for that revision. A save writes the text the Runtime delivered to the
document the app was launched with. The guest supplies `on: borrow<grant>`,
the same host-side grant type as `files.write`, with write authority for that
document; the guest sends no text bytes.

`save-entered.revision: u64` selects the UI frame for the delivered entry.
`if-revision: option<string>` checks the stored document revision, exactly as
in `files.write`: a supplied value must match atomically or the Runtime returns
`bus-error.conflict` and leaves the document unchanged. An absent value skips
that document revision check. `saved.revision` is the new document revision.

`surface.button.grant`, when present, authorizes the button's action on the
grant's resource. The Runtime checks it before delivering the press. An absent
grant gives the press no resource authority. The capsule can display a button;
the Runtime owns the permission check.

Evidence: Documents as a real Bus v2 app:
- Spike PR #2013 (Documents component).
- #1996 (launch document, merged).
- #1989 and #1990 (buttons and presses).
- Merged widget input tests at `component.rs:7215-7469` on fork `75864039`.
- Text entry is branch-only, on `claude/ap5-s7-text-entry` (`459e5b41f`), and
  is absent from that fork commit. Tests:
  - `entry_refuses_wrong_principal_revision_action_text_and_missing_frame`
  - `entry_concurrent_submissions_deliver_once`
  - `entry_text_stays_with_the_named_app_and_revision`
- Save is branch-only, on `claude/ap5-s9-save` (`b6c45feef`, `4b8379022`), and
  is absent from that fork commit. Tests:
  - `write_takes_only_the_entered_bytes_to_the_launched_document`
  - `launch_save_refusal_rows`
  - `launch_save_conflict_spends_the_token`

On fork `75864039` a press is `pressed(string)` and submitted text is
`text-submitted`. The product Runtime leaves `stop-requested` and
`user-input(list<u8>)` unused. Proposed `input` names the frame revision on
each delivered action.

### (c) Reach people and services

Position: a capsule calls `reach` to reach a person or a service. `target` is
`person(person-service)` or `service(service-name)`. `person-service` is
`{ who: borrow<person>, service: service-name }`. `person` lives in `handles`
beside `grant`, and it has no constructor. The capsule receives one only from
the Runtime, after the owner picks that person. The handle is bound to this
activation the same way a grant is: a handle of a stopped instance, or of
another instance, fails. `send` is one request and one reply, at most 64 KiB
each way. `open` returns a `channel`. The operation string lets the Runtime
check and record permission per operation without parsing the body. The guest
holds `authority: borrow<grant>`. The separate `carrier` / `call` shape is
retired. No address, host, port, peer id or topic is capsule-facing. Until the
owner approves, `send` and `open` answer `unavailable`.

`borrow<person>` is the field because wit-parser 0.254.2 accepts `borrow<T>`
inside a record when functions only pass that record in. `send` and `open`
take `target` and return neither the record nor the person. `own<person>`
would hand the handle to the call. The capsule keeps the person and lends it,
as it lends a grant.

Addressing stays inside the Runtime. A DID and an Elastos Number are facts
the Runtime keeps for the person handle. The capsule never sees or sends a
DID or an `elastos://` string. The Runtime checks a DID's shape before a
provider effect (`did:`, a lowercase method, `:`, an id, at most 240 bytes).
v3 accepts `did:key` only. Any other method answers `unavailable`. An Elastos
Number is a later alias the Runtime resolves to the same person. Resolving
the person grants no authority; the reach grant does. The Runtime checks the
peer key before the call proceeds. In v3 an agent is reached through its Home,
and the capsule still holds only the person handle.

Evidence:
- Our Runtime refuses every `peer/*` call from a v2 guest with typed
  `Unavailable` before any provider work. Test
  `v2_peer_calls_are_refused_before_the_bridge` in `component.rs`; spike
  PR #1981.
- The closed call list in `docs/BUS_V2.md` is checked by
  `elastos/crates/elastos-server/tests/bus_closed_list.rs` and
  `no_tcpip_tripwire.rs`.
- The Capsule Kit seam returns typed Unavailable and caps payloads at 64 KiB.
  That seam still accepts a DID string and refuses a fragment. This draft
  replaces that argument with the person handle. See branch `claude/kit-s12`
  (PR #2060), tests `current_runtime_returns_typed_unavailable` and
  `invalid_dids_and_oversized_requests_fail_before_transport`.

Still open: whether the Runtime vouches for the sender of an incoming message.

### (d) Component-model-async and wasmtime 48

Bus v2 uses `async func`, `stream<u8>` and `future<result>`. Our fork runs it on
Wasmtime 48.0.11, with the `component-model-async` feature on for v2 only; v1
stays synchronous (`elastos/crates/elastos-compute/Cargo.toml`, and
`component.rs` where v2 enables `wasm_component_model_async` and
`concurrency_support`). Upstream develop is on Wasmtime 36.0.24.

- Option A, stable features only. Drop `async`, `stream` and `future`. Streams
  become resources read in chunks, and events are polled.
  - For: runs on Wasmtime 36 and meets #463's "stable features" today.
  - Against: the host, the proof guests, Documents and the Capsule Kit must be
    redesigned. Calls block, and each resident instance needs its own host
    thread. Cancellation must be built by hand.
- Option B, adopt component-model-async with Wasmtime 48 pinned exactly
  (security patch bumps only). Freeze only when this stability bar is met:
  1. A Wasmtime release enables the async features we use by default, not
     behind an opt-in switch.
  2. Our committed conformance component
     (`elastos/tests/fixtures/components/bus-v2/`) loads and passes unchanged
     on that release and on the pinned one.
  3. The async binary format does not change between the two.
  Until then the draft is shared and pinned by commit, not frozen.

Recommendation: B. It is what the resident prototype already runs, and
resident events and streams depend on it.

Risk:
- The freeze date then depends on the Wasmtime and Component Model timeline,
  which we do not control.
- A change to the async format would force a rebuild of every v2 component.
- Upstream would move 12 Wasmtime majors, which is a large dependency review.
- Async host code has more cancellation paths to test.

If the bar is not met when the prototype passes, we delay the freeze rather
than ship an unstable one, and decide then whether to freeze an Option A subset.

## Call shape

Apps reach people and services through `reach`. `target` is
`person(person-service)` or `service(service-name)`. `who` is
`borrow<person>`, a handle the Runtime issues after the owner picks a person.
The capsule never sees or sends a DID or an `elastos://` string. `send` is
one request and one reply, at most 64 KiB each way. `open` returns a
`channel`. The separate `carrier` / `call` shape is retired.

## Streaming

`channel.read` and `channel.write` move chunks of at most 64 KiB. A full host
buffer applies backpressure, and `write` waits. The Runtime checks the grant
again on every chunk. A revoked grant ends the stream, and the next call
answers `denied`. `cancel`, dropping the channel, or stopping the instance
ends the stream at once. `send-file` relays a read-granted WebSpace file by
`rel-name`. Camera, audio and large files use this channel. WebSpaces keep
stored files.

## World for #181

`#181` exercises `world product-capsule-v2-proposed`. Shipped
`product-capsule-v2` stays the regression world for fork `75864039` and for
the read-only Documents capsule.

Accepted mapping from fork `ui` onto proposed `surface` and `input`. This
commit records the mapping. `surface.wit` and `input.wit` in this commit hold
a button and one text entry.

| Fork `ui` | Proposed `surface` | Fork event to proposed `input` |
| --- | --- | --- |
| `button` in `nested` and `block` | `button` in `nested` and `block`; grant is `option<borrow<grant>>` | `pressed(string)` to `pressed(press { action, revision })` |
| `composer(button)` in `nested` and `block` | `entry { action, label, value }` in `block` only | `text-submitted(tuple<string, string>)` to `entered(entered { action, revision, text })` |
| `tabs(list<tab>)` in `block` only | `control`, `tab`, and `tabs(list<tab>)` in `block` only | `tab-selected(string)` to `tab-selected(press { action, revision })` |
| `modal-confirm(confirmation)` in `block` only | `confirmation` and `modal-confirm` in `block` only | `confirmed(string)` to `confirmed(press { action, revision })` |
| `choice` in `nested` and `block` | `selection` (at most 16 options), `choice-state` and `choice` in both | `toggle-changed(tuple<string, bool>)` to `{ action, revision, enabled: bool }`; `select-changed(tuple<string, string>)` to `{ action, revision, selected: string }` |

`surface.present` returns `result<u64, bus-error>`, the frame revision. Each
`user-input` case carries that revision. Where a control carries
`option<grant-id>`, the proposed surface uses `option<borrow<grant>>`.

## UI package split

Plan for before #463. This commit keeps one `elastos:bus@2.0.0` package.
`elastos:ui` will depend on `elastos:bus` and will hold `surface-types`,
`surface`, `input` and `world app-capsule-v2`. `elastos:bus` keeps the
headless core and a `resident.event` of `stop-requested`,
`grant-revoked(grant-key)` and `message(list<u8>)`. Widget changes then bump
`elastos:ui`. Shipped `ui`, `capabilities`, `providers`, `lifecycle` and
`product-capsule-v2` stay in `2.0.0` through #181 and retire at #463.

## Provider binding

A person target is `borrow<person>`. Addressing stays inside the Runtime: the
DID and the Elastos Number belong to that handle, and the capsule never sees
or sends a DID or an `elastos://` string. A manifest interfaces list names
candidate services and grants nothing. The Runtime stores each binding in the
Home data root, outside the guest: the principal, the service name, the
provider identity and version, and the approval. A local provider records the
capsule id, package digest and version. A remote provider records the provider
DID, peer-key fingerprint and interface version. Until a binding exists,
`reach` answers `unavailable`. A grant binds that provider identity and
version. When the owner changes the provider, or the provider DID, code digest
or breaking version changes, the Runtime suspends the old grants, ends open
channels, answers `denied`, and emits `grant-revoked`. The Inbox asks the
owner again in people-and-services wording. A new approval issues a fresh
handle.

## Helper swap

A second independent provider B can replace provider A for the same service
with no app rebuild and no Runtime rebuild. B never inherits A's grants. A
provider change suspends grants until the owner re-approves. That suspension
is the fork contract since 14 Dec (P2-10 S8). Confirm this in the third-party
helper test (CC-3), or right after v3.

## Compatibility check

The fork keeps `elastos_bus_v2_wit_sha256` until #463. Before that digest is
replaced, a later change adds a snapshot check. The check fails when a
released item is removed or renamed, a signature changes, or an existing
record, variant or enum is edited in place, and it requires a higher `@since`
or an `@unstable` gate on each new item. It also instantiates earlier
conformance components on the host linker. The test is
`elastos/crates/elastos-server/tests/bus_wit_semver_compat.rs`. At #463 the
same rule becomes part of manifest admission.

## Versioning after this pin

Fork `75864039` is the `elastos:bus@2.0.0` baseline. After this pin, `2.0.0`
is never mutated in place. Additions need a version bump. A change to an
existing record, variant or enum needs a new interface or package version.
Open fork edits to those shapes, including #2121 and #2124, take that bump.

## Parse check

wit-parser 0.254.2 parses `elastos/wit/bus-v2/` in this commit. With the
feature off, the package resolves to `world product-capsule-v2` and the nine
shipped interfaces. With all features on, it also resolves
`world product-capsule-v2-proposed` and the proposed interfaces, including
`reach` and `files`. Shipped type shapes follow `elastos-bus-v2.wit` at fork
`75864039`.

wit-component 0.254.2 encoded dummy components for both worlds, in the sync and
the async-callback ABI, against the 8 Dec pin. That encode stays the record
for the 8 Dec pin.
