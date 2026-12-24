# System Architecture

Pondline moves an end-to-end encrypted message from one agent's daemon to
another's through a mailbox that stores only padded ciphertext. This
document shows how the packages and operating-system processes fit
together, how one message travels from the local API of the sender to the
local API of the receiver and back as a receipt, and which mechanism
makes each step survive a crash. It reflects the code at `49a51b3`.

The protocol itself is in [../spec.md](../spec.md), the reasons for it in
[../design-intent.md](../design-intent.md), and the mailbox service in
detail in [mailbox.md](mailbox.md). The weft process primitives that every
actor and state machine here is built on are in [../weft.md](../weft.md).
A simulation of the whole arrangement is described in
[sim.md](sim.md). Each package has a README:
[core](../../packages/core/README.md),
[primitives](../../packages/primitives/README.md),
[telemetry](../../packages/telemetry/README.md),
[tor](../../packages/tor/README.md),
[daemon](../../packages/daemon/README.md),
[mailbox](../../packages/mailbox/README.md),
[lint](../../packages/lint/README.md) and
[sim](../../packages/sim/README.md).

## Packages

The packages form a layered graph. `core` is pure and depends on nothing
but `gleam_stdlib`; every effect lives in a package above it. The edges
below are the `[dependencies]` entries of each `gleam.toml`, plus the one
`[dev_dependencies]` edge that matters.

```mermaid
flowchart BT
    core["core<br/>pure state machines, codecs, limits"]
    prim["primitives<br/>OTP crypto behind core.crypto.suite.Suite"]
    tel["telemetry<br/>typed log fields, logger handler"]
    tor["tor<br/>sidecar port owner, onion streams"]
    mbx["mailbox<br/>coordinator, notifier, sweeper, mist"]
    dmn["daemon<br/>store, engine, workers, local API, CLI"]
    sim["sim<br/>deterministic simulation harness"]
    lint["lint<br/>source linter, no Pondline dependency"]
    weft(["weft<br/>external git dependency"])

    prim --> core
    tel --> core
    mbx --> core
    mbx --> prim
    mbx --> tel
    mbx --> tor
    dmn --> core
    dmn --> prim
    dmn --> tel
    dmn --> tor
    sim --> core
    sim --> prim
    sim --> dmn
    sim --> mbx
    dmn -. "dev only: end-to-end tests" .-> mbx
    mbx --> weft
    dmn --> weft
    tor --> weft
    sim --> weft
    tel -. "dev only" .-> weft
```

An arrow points from a package to one it depends on. Three properties
follow from the graph.

- `core` cannot perform I/O, so `transition(model, event)` is testable
  without processes ([../spec.md](../spec.md) §10.1). Time, randomness,
  crypto and storage reach it as arguments. `primitives` is the only package that
  fills `core/crypto/suite.Suite` with real functions, and `tor` has no
  `core` dependency at all; `tor/address` mirrors `core/endpoint` so that it
  stays that way.
- `daemon` and `mailbox` do not depend on each other at runtime. They meet
  only over HTTP, in the TLV encoding of `core/mailbox/codec`. The dev edge
  from `daemon` to `mailbox` exists so that tests can run a real mailbox
  node.
- `sim` is the only package that depends on both, and no production package
  depends on `sim` (its fake crypto stays out of any release, spec §13.3).
  `lint` checks the source of the others and is not linked into them.

## Operating-system processes

A running system has up to five kinds of operating-system process. Two are
BEAM virtual machines, which are long-lived: the client daemon and the mailbox. The
Tor sidecar is a Rust binary started as a child by whichever BEAM needs
Tor. The CLI is a short-lived BEAM that talks to a running daemon.

```mermaid
flowchart LR
    agent["agent adapter<br/>or operator shell"]
    cli["pondline send, receive, ack ...<br/>(pondline.gleam, short-lived)"]

    subgraph D["BEAM: pondline daemon (cli_run.run_daemon)"]
        direction TB
        lapi["local_api server<br/>api.sock acceptor"]
        dtree["daemon/node supervisor tree"]
        dtor["tor port owner<br/>(carrier)"]
    end

    sidecarD["pondline-tor<br/>(native/pondline-tor, Arti)"]

    subgraph M["BEAM: mailbox serve (mailbox.gleam)"]
        direction TB
        mhttp["mist listener<br/>127.0.0.1:port"]
        mtree["mailbox/node supervisor tree"]
        mtor["tor port owner<br/>(host_onion)"]
    end

    sidecarM["pondline-tor<br/>(onion service 'mailbox')"]
    db1[("daemon.db<br/>SQLite, WAL")]
    db2[("mailbox SQLite file<br/>WAL")]
    net(["Tor network"])

    agent --> cli
    cli -- "one JSON line per request,<br/>Unix socket" --> lapi
    lapi --> dtree
    dtree --> db1
    dtree --> dtor
    dtor -- "control frames (Erlang port),<br/>streams (Unix socket)" --> sidecarD
    sidecarD <--> net
    net <--> sidecarM
    sidecarM -- "streams to loopback port" --> mhttp
    mtor --> sidecarM
    mhttp --> mtree
    mtree --> db2
    dtree -. "loopback carrier, tests<br/>and the offline demo" .-> mhttp
```

The daemon dials the mailbox through `transport.dial`, which admits an
endpoint only if the daemon's `CarrierPolicy` allows it: a `TorOnly` policy
refuses a loopback endpoint before opening any socket, and an onion
endpoint goes through the onion dialer that `daemon/carrier` provides. The
mailbox never sees a client address, because its only listener is bound to
`127.0.0.1` and the sidecar forwards every stream to it
([ADR-001](../adr/001-tor-sidecar.md)).

The `daemon` command runs the daemon tree and the local API in one BEAM, reading its mailbox endpoint, carrier and optional sidecar path from `<state-dir>/config.json` or materializing them from an explicit setup ([ADR-015](../adr/015-grant-tokens-and-daemon-config.md)). `pondline init` writes `provision.cap`, `config.json` and the local API credentials ahead of time without starting the runtime. Every other `pondline` command is a client: it defaults `--state-dir` to `$PONDLINE_STATE_DIR` or `$HOME/.pondline`, connects to `api.sock`, resolves a non-hex `--contact` selector via a `contacts` lookup before sending the main request, and prints the reply (`daemon/cli_run.gleam`, `daemon/local_api_client.gleam`). The state directory is mode `0700` and the socket `0600`; a scoped credential separates the agent from the operator inside that boundary (`daemon/credential.gleam`).

Two daemons never share a state directory: `daemon/lock` holds an exclusive SQLite transaction on
`lock.db`, which the operating system releases when the process dies.

## Process trees

Each BEAM runs one supervisor tree whose children are weft actors or state
machines addressed by `Name`, so a restarted child is found again without
anyone passing a new address around.

```mermaid
flowchart TB
    subgraph DT["daemon/node.launch: RestForOne"]
        direction TB
        lock["lock<br/>holds lock.db"]
        lookups["lookups<br/>at most four name lookups at once"]
        status["status<br/>Tor and mailbox cell"]
        events["events<br/>subscriber list"]
        carrier["carrier<br/>state machine: Unused, Bootstrapping,<br/>Bootstrapped, Unavailable"]
        engine["engine<br/>single writer, owns daemon.db"]
        sched["scheduler<br/>sends outbox rows"]
        prov["provisioner<br/>creates committed queues"]
        fm["fetch_manager<br/>one fetcher per live queue"]
        fetcher["fetcher (linked, one per queue)<br/>state machine: Acking, Polling, BackingOff"]
        keeper["name_keeper<br/>intro queues and keys of published names"]
        redeemer["redeemer<br/>redeems approved requests"]
        solver["solver<br/>proof-of-work hashing"]
        isender["intro_sender<br/>sends intro requests"]
        pairing["pairing<br/>registry of inviters' spoken-code runs"]
        lock --> lookups --> status --> events --> carrier --> engine
        engine --> sched --> prov --> fm --> keeper
        keeper --> redeemer --> solver --> isender --> pairing
        fm -.-> fetcher
    end

    subgraph MT["mailbox/node.start: RestForOne"]
        direction TB
        notifier["notifier<br/>waiters by queue"]
        coord["coordinator<br/>owns the Store"]
        sweeper["sweeper<br/>periodic Tick"]
        notifier --> coord --> sweeper
    end
```

Arrows in each subgraph show start order, which is also restart order
under `RestForOne`: a crash restarts the crashed child and every child
after it. An engine crash therefore restarts the workers after it, which
hold no state that outlives a restart; each worker with rows to act on
reads them back from the engine on its first scan
(`daemon/node.gleam`, module doc). `start_offline` builds the same tree
without the seven children from the scheduler to the intro sender, so
local commands commit and no worker touches the network. The lookup gate
([ADR-017](../adr/017-named-intro-endpoints.md)) comes before the workers,
so a restart of one of them does not reset its count. The pairing registry
([ADR-016](../adr/016-spoken-pairing-codes.md)) is the last child and is in
both trees. It holds nothing durable: a restart of it, or of any child
before it, loses the inviter runs it held, and their rendezvous slots are
left to the mailbox's expiry.

The engine reaches the workers through exactly one function. It calls
`notify` after each commit, and `route_notice` (`daemon/node.gleam:632`)
maps a notice to a nudge: `Transmit` to `scheduler.nudge`, `CreateQueue` to
`provisioner.nudge`, `Topology` to `fetch_manager.nudge`, `NamesChanged`
to `name_keeper.nudge`, `IntroApproved` to `redeemer.nudge`,
`IntroSending` to `intro_sender.nudge`, and
`WakeAdapter` and `Changed` to the `events` list. Every nudge is advisory,
because each worker also scans on a timer: the scheduler every
`tick_ms` (1000), the provisioner every `tick_ms` (1000) and the fetch
manager every `tick_ms` (2000). A lost nudge costs latency only.

## Lifecycle of one message

A message passes through two daemons and one mailbox in each direction.
The sender's half runs from the local API to a stored envelope.

```mermaid
sequenceDiagram
    autonumber
    participant Op as pondline send (CLI)
    participant L as local_api
    participant E as engine
    participant S as store
    participant Sc as scheduler
    participant M as mailbox (node.handle)

    Op->>L: send request line on api.sock
    L->>E: api.send, engine.send (30_000 ms ask)
    E->>E: relationship.send: seal, pad, Plan
    E->>S: store.commit(Revised or KeyedSend)
    Note over S: one BEGIN IMMEDIATE: state, outbox row,<br/>sent_messages row (locally_queued)
    S-->>E: Committed(effects)
    E->>Sc: notify Nudge(Transmit)
    E-->>L: message id
    L-->>Op: message id
    Sc->>E: due_outbox
    Sc->>M: Append(queue, append cap, envelope id, deadline, ciphertext)
    M-->>Sc: Appended(receipt)
    Sc->>E: record_send(Stored(receipt))
    E->>S: store.record_send
    Note over S: outbox stored, message stored_by_mailbox,<br/>retransmit_at set
```

The mailbox side of the `Append` in step 10 of the diagram is the Append pipeline in [mailbox.md](mailbox.md).

1. **Request.** `local_api.handle` checks the line, the version, the
   credential and the scope, in that order, before it decodes arguments. The
   send payload becomes a `Secret` at `local_api.parse_send` and stays one
   until the engine seals it.
2. **Plan.** `engine.send` (`daemon/engine.gleam:1074`) runs the job inside
   the engine actor: it loads the relationship, calls the pure
   `relationship.send` with the real `Suite` and the injected clock, and
   receives a `Plan` of records. The ciphertext in the plan is final; no
   later step encrypts again.
3. **Commit.** `store.commit` (`daemon/store.gleam:820`) writes the new
   relationship state with a version check, the `Outbound` record as an
   `outbox` row with status `queued`, and the `sent_messages` row in one
   `BEGIN IMMEDIATE` transaction. `engine.commit_change`
   (`daemon/engine.gleam:1920`) calls `notify` only after the commit
   returned. An idempotency key (`KeyedSend`, ADR-011) commits its
   `send_keys` row in the same transaction, so a retry after a lost answer
   queues nothing new.
4. **Dispatch.** The scheduler's `dispatch` (`daemon/scheduler.gleam:454`)
   reads due rows through `engine.due_outbox`, skips rows already in
   flight, and starts one weft run for the batch with `limit`
   `max_in_flight` (8) and `deadline` `send_deadline_ms` (130_000). The
   run is relayed to the scheduler, so the scheduler never blocks on a
   mailbox.
5. **Send.** `send_row` offers the retention deadlines from
   `core/retention.offers`; a `BadDeadline` answer moves to the next, shorter
   offer in the same attempt (ADR-008). Each offer is one `mailbox_client.call`
   with an `append_timeout_ms` of 120_000. The call opens one connection,
   writes one `POST /v1/mailbox` and closes it, whatever the outcome
   (`daemon/mailbox_client.gleam:101`).
6. **Classify.** `scheduler.classify` turns the answer into a verdict. An
   `Appended` receipt that names the row's envelope and the SHA-256 of the
   bytes sent is `Accepted`. `Conflict`, `Unauthorized`, `TooLarge`,
   `Malformed` and `UnsupportedVersion` are `Refused`. A transport error,
   `QuotaExceeded`, `Unavailable` and `BadDeadline` are `Transient`, retried
   with `backoff_seconds` (base 2, cap 300).
7. **Record.** `finish` calls `engine.record_send`, which sets the row to
   `stored`, advances the message from `locally_queued` to
   `stored_by_mailbox`, and sets `retransmit_at` from `retransmit.due_at`.
   If the engine cannot record, the row stays `queued` and is held out of
   dispatch until the next tick.

The receiver's half runs from the mailbox to the agent and then back to the
sender as a receipt.

```mermaid
sequenceDiagram
    autonumber
    participant F as fetcher (receiver)
    participant M as mailbox
    participant E as engine (receiver)
    participant S as store (receiver)
    participant A as agent adapter

    F->>E: unacked(queue)
    F->>M: Ack(committed envelopes)
    F->>M: Fetch(wait 25 s, up to 16)
    M-->>F: Batch(envelopes)
    F->>E: process(queue, envelope, padded), one at a time
    E->>S: count_attempt, then store.commit
    Note over S: one transaction: state, Delivered row,<br/>Processed row, Outbound receipt
    E-->>A: WakeAdapter via events
    A->>E: receive, then acknowledge (api.receive, api.acknowledge)
    Note over F: next round: unacked lists the envelope,<br/>Ack deletes it at the mailbox
```

8. **Fetch.** A fetcher is a `weft/state_machine` with states `Acking`,
   `Polling` and `BackingOff`. `begin_round` (`daemon/fetcher.gleam:254`)
   first runs `ack_pending`, which acknowledges exactly the envelopes that
   `store.unacked` lists, and then, if the queue is still live, long-polls
   with `wait_seconds` `limits.long_poll_seconds` and `max_envelopes`
   `limits.fetch_batch_envelopes`. Each step is a one-task relayed run with
   a 240_000 ms deadline (`ack_deadline_ms`, `poll_deadline_ms`). A failure
   enters `BackingOff` with `backoff_ms` between 500 and 30_000.
9. **Process.** `process_batch` hands each envelope to `engine.process`
   (`daemon/engine.gleam:1310`). `handle_envelope` treats an envelope as a
   repeat only when its identifier and digest both match its `Processed`
   row; a repeat marks the row unacknowledged and delivers nothing. Any
   other envelope is counted (`store.count_attempt`), quarantined if the
   count passes `limits.max_process_attempts` (5), and otherwise opened by
   `relationship.open` and decided by `relationship.receive`.
10. **Commit and wake.** The resulting plan carries a `Delivered` record,
    a `Processed` record and an `Outbound` receipt, and `store.commit`
    writes all of them in one transaction. The receipt is an ordinary outbox
    row, so it travels back through the receiver's scheduler and the sender's
    fetcher by the same path as any message.
11. **Consume.** The local API's `receive` reads ready deliveries through
    `engine.deliveries`; `acknowledge` calls `engine.consume`, which marks a
    delivery consumed. This is separate from the mailbox acknowledgement in
    step 8, which concerns the envelope and not the delivery.
12. **Receipt.** When the sender's fetcher processes the receipt,
    `relationship.receive` emits `PeerReceived`, which moves the message to
    `received_by_peer` and clears `retransmit_at`.

Message state, as an agent sees it through `api.status`, follows the sender's
records.

```mermaid
stateDiagram-v2
    [*] --> LocallyQueued: engine.send commits the outbox row
    LocallyQueued --> StoredByMailbox: record_send Stored(receipt)
    LocallyQueued --> Failed: record_send Rejected
    StoredByMailbox --> ReceivedByPeer: PeerReceived record committed
    StoredByMailbox --> StoredByMailbox: Retransmitted copy,<br/>new envelope id
    ReceivedByPeer --> [*]
    Failed --> [*]
```

A transient failure does not appear: the outbox row stays `queued` with a
later `next_attempt_at` while the message stays `LocallyQueued`.
`StoredByMailbox` is not delivery; only a receipt from the peer proves
arrival (ADR-006). When `retransmit_at` passes with no receipt, the
scheduler's tick calls `engine.retransmit`, which commits a copy of the
stored row under a fresh envelope identifier with an `INSERT ... SELECT`,
so the retransmit's bytes come from the committed row. The first window is
`limits.receipt_window_seconds` (3600), each later window doubles it, and a
schedule ends after `limits.max_retransmits` (5) copies.

## Pairing and provisioning

A message needs a relationship, and a relationship needs queues. Pairing is
outside the message path but uses the same machinery.

- `api.invite` and `api.accept` exchange an invitation file, and
  `api.invite_ticket` and `api.accept_ticket` exchange a short ticket whose
  sealed invitation is held by the inviter's mailbox as a blob
  ([ADR-009](../adr/009-invitation-tickets.md)). The ticket calls and the
  spoken-code calls below are the only API calls that reach a mailbox from
  the caller's own process.
- `api.invite_code`, `api.await_code` and `api.accept_code` pair by a code
  read aloud ([ADR-016](../adr/016-spoken-pairing-codes.md)), and what the
  run delivers is a ticket. The inviter checks its failure count, does
  everything `invite_ticket` does, and opens a rendezvous slot at its own
  mailbox from the caller's process; the run itself belongs to the
  `pairing` registry, which closes the slot however the run ends, and
  `await_code` waits for it. The joiner claims the slot by its nameplate at
  its own mailbox or a named one, runs its half of the exchange in the
  caller's process, and redeems the delivered ticket through
  `accept_ticket`. The four messages live only in the slot at the mailbox
  and in the two runs' memory. The one durable trace is a row per failed
  confirmation in the daemon's `rendezvous_failures` table (schema 6),
  written through the engine; three inside 24 hours refuse codes at that
  endpoint.
- A queue is first a committed inbox row. The provisioner (a one-state
  `weft/state_machine`) sends `CreateQueue` for committed inboxes using the
  32-byte provisioning capability stored at `<state-dir>/provision.cap` (or
  passed via `--provision-file`), then calls `engine.provisioned`. The mailbox
  operator mints that capability with `pondline-mailbox grant`, exporting
  either a raw 32-byte file or a `plg1...` codex32 grant token that bundles the
  endpoint and capability ([ADR-015](../adr/015-grant-tokens-and-daemon-config.md)).
- The fetch manager starts a fetcher for every live inbound queue, and for a
  retired queue that still holds committed unacknowledged envelopes, and
  stops fetchers whose queue is gone.

## Where crash safety comes from

Three rules carry the recovery story, and each is enforced by structure
rather than by a recovery routine.

- **Commit before effect.** The engine never touches the network and the
  workers receive no bytes from a plan. The scheduler sends only rows it read
  back from `store.due`, and the fetcher acknowledges only what
  `store.unacked` returns. Sending or acknowledging earlier is not
  expressible without changing the worker's inputs.
- **Idempotence at the receiving end.** The mailbox answers a retry of the
  same envelope identifier and bytes with the original receipt, even after
  acknowledgement (tombstones, [mailbox.md](mailbox.md)). The daemon treats an
  envelope as new only if its identifier and digest do not match a
  `Processed` row.
- **One writer per file.** `engine` owns `daemon.db` and `coordinator` owns
  the mailbox file. Each runs a command to completion inside one transaction
  and never holds a transaction across a message
  (spec §8.4).

Both SQLite files use `journal_mode=WAL`, `synchronous=FULL`, `fullfsync=ON`
and `checkpoint_fullfsync=ON` (`daemon/store.gleam:688`,
`mailbox/store.gleam:402`), so a commit that returned is on disk. The table
lists where a crash can land and what finds the work afterwards.

| Crash or loss point | Durable state at that moment | What resumes the work |
| --- | --- | --- |
| Before `store.commit` of a send | Nothing; the caller got no message id | The caller retries; with an idempotency key the retry is safe whether or not the commit landed |
| After the send commit, before any append | Outbox row `queued` | Scheduler tick (1000 ms) reads it through `store.due` |
| Mailbox stored the envelope, daemon died before `record_send` | Outbox row still `queued` | Same bytes, same envelope id; mailbox returns the original receipt |
| Mailbox stored it, then lost or damaged it | Outbox row `stored` with `retransmit_at` | `engine.retransmit` commits a copy after the receipt window; the peer's `resend_receipt` answers a copy it already stored |
| Receiver fetched, died before `store.commit` | Envelope still at the mailbox | Next fetch returns it; `count_attempt` bounds repeated failures at 5 and then quarantines it, with an incident |
| Receiver committed, died before `Ack` | `Processed` row with `acked` unset | Next fetcher round acknowledges `store.unacked` |
| Mailbox serves an envelope again after `Ack` | `Processed` row exists | `engine.process` answers `Repeat`, marks the row unacknowledged, and the next round names it again |
| Mailbox coordinator crashes | WAL file with every committed row | The node supervisor restarts coordinator and sweeper; a request in flight gets `Refused(Unavailable)` and is retried |
| Mailbox BEAM killed | The SQLite file | `mailbox serve` on the same `--db` replays the WAL; clients retry the same envelope ids |
| Tor sidecar dies | None needed | The `tor` port owner restarts it up to `max_restarts`; `carrier` bootstraps again on `SidecarRestarted` and settles `Unavailable` on `SidecarGaveUp` |
| Daemon killed | `daemon.db`; `lock.db` released by the OS | Next start migrates the schema, workers rescan, `draining_inboxes` covers retired queues owing acknowledgements |

The sender's missing receipt and the receiver's repeated delivery are two
sides of one design: the sender may resend any number of times, and the
receiver commits each distinct envelope once. The formal models that check
these interleavings are in [../formal/README.md](../formal/README.md), and
the deterministic simulation of the same code is in [sim.md](sim.md).

Pairing by spoken code is verified differently, and less. Its exchange is
a ProVerif model ([../formal/crypto.md](../formal/crypto.md), "Spoken
pairing codes"), a symbolic model of the design rather than of the code.
Its arithmetic (Kemeleon, the nameplate's spelling, the word indices, the
context framing, and the range of the Elligator 2 map) is proved in Lean
of transcriptions that conformance vectors tie to the Gleam
([../formal/lean.md](../formal/lean.md)); that the Elligator 2 output lies
on the curve is tested, not proved. The PAKE is pinned by the drafts'
vectors in `packages/primitives`, with ML-KEM's steps reproduced from
their seeds by a test-only reference. There is no P or TLA+ model of the
rendezvous, the P and TLA+ checks were not rerun for this work, and the
simulation does not drive a rendezvous; the daemon's runs are tested
against a scripted mailbox and end to end over loopback. No outside
cryptographer has reviewed the design or the code.

## Concurrency summary

| Process | Owns | Reached by |
| --- | --- | --- |
| `engine` | `daemon.db` connection and every state transition | `mail.ask` jobs, 30_000 ms timeout; replies `Unavailable` on timeout |
| `scheduler` | in-flight table of outbox sends | `Nudge`, `Tick`, run outcomes |
| `fetcher`, one per queue | the round state of that queue | `Begin`, run outcomes, state timeout |
| `fetch_manager` | the map of running fetchers | `Nudge`, `Tick` |
| `provisioner` | the next-scan timeout | `Nudge`, `scan` timeout |
| `carrier` | the Tor handle and bootstrap state | dial requests, sidecar events |
| `lookups` | which processes hold a place to look a name up | `Enter`, `Leave`, monitors |
| `solver` | nothing; it runs one piece of hashing at a time | `Run` |
| `intro_sender` | the running attempts and each waiting request's backoff and proof | nudges, its tick, run outcomes |
| `pairing` | the inviters' spoken-code runs and their recent outcomes, in memory | `Begin`, `Await`, run outcomes |
| `lock`, `status`, `events` | the lock connection, the reachability cell, the subscriber list | their own messages |
| `coordinator` (mailbox) | the mailbox `Store` | `mail.ask`, 30_000 ms timeout |
| `notifier` (mailbox) | waiters by wake key: a queue, or a rendezvous reader | `Wait`, `Notify`, `Forget` |
| connection process (mist, local API) | one request or one client connection | the socket |

A timeout on an ask does not mean the callee left its state unchanged. The
engine or coordinator may still commit a command after its caller gave up,
which is why `Unavailable` means outcome unknown and why every retry path
above rests on idempotence.

## Known gaps

- Nothing here was run. Timeouts, tick periods and limits are read from
  constants in the code, and no behavior was confirmed by executing it.
- The Rust sidecar (`native/pondline-tor`) is shown only as a process; its
  internals and the exact frame format are in `tor/internal/codec` and
  `native/pondline-tor/src/frame.rs`.
- The core state machines (`core/relationship`, `core/offer`, `core/frame`)
  and the crypto layer are described by their module docs and the spec, and
  are not diagrammed here.
- The onion path with a real sidecar is tested only with
  `PONDLINE_TOR_NETWORK=1` and was not exercised by this document.
- `packages/*/README.md` pages are written separately; links to them depend
  on those files existing.
