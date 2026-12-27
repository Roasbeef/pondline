# daemon

## Purpose

The client side of Pondline: what an agent's machine runs to talk to
mailboxes. It holds the mailbox HTTP client of spec §6.1, a carrier-neutral
transport, and the client daemon's runtime of spec §10.2: the durable store,
the single-writer engine that drives the pure `core` state machines, the
delivery scheduler, the per-queue fetchers, the queue provisioner and the
supervisor tree, behind the in-process `daemon/api`. It owns the effects that
`core` may not: sockets, SQLite, the wall and monotonic clocks, and
processes.

## Key Types

- `daemon/transport`: `Connection` (three functions over one open byte
  stream: `send`, `receive`, `close`), `Dialer` (the daemon's
  `CarrierPolicy` plus an injected `dial_onion`), `dial`, and
  `TransportError`. The loopback carrier is a `mug` TCP socket to
  `127.0.0.1`.
- `daemon/mailbox_client`: `call(dialer, endpoint, isolation_group, request,
  timeout_ms) -> Result(Response, ClientError)`, `effective_timeout` (a
  long-poll `Fetch` gets its wait plus `long_poll_margin_ms`), and
  `ClientError`.
- `daemon/internal/ffi_clock`: the one monotonic clock read, used for call
  deadlines.

## Relationships

Depends on `core` (the state machines, codec, typed protocol, snapshots,
endpoints and limits), `primitives` (the real `Suite`), `tor` (the sidecar and
onion streams, wrapped as a `transport.Connection` only in `daemon/carrier`),
`telemetry` (logging, ADR-012), `sqlight`, `simplifile`, `gleam_json` (the
local API), `gleam_stdlib`, `gleam_erlang`, `gleam_otp` and `mug` (loopback
TCP). Dev: `parrot` generates `daemon/sql` under `make gen-sql`, which imports
the trimmed copy of its runtime in `daemon/internal/sql_param` instead
(ADR-007, addendum); `glisten` runs the
test fake server and `mailbox` runs a real mailbox node in the end-to-end
tests. `transport` itself still takes the onion carrier as a function.

## Traffic

Outbound only. One `call` opens one connection, writes one `POST
/v1/mailbox` (`Connection: close`), reads one response and closes. No
process is spawned and no message is sent; the call blocks its caller up to
the deadline. The isolation group passed to the onion dialer is the queue id
in hex, one circuit group per queue.

## Invariants

- `dial` checks `endpoint.admit` against the policy before doing anything,
  so a loopback endpoint under `TorOnly` opens no socket
  (`test/daemon/mailbox_client_test.gleam`, `transport_test.gleam`).
- The client never follows a redirect, never reads a proxy setting and
  reaches the network only through its `Dialer`.
- One deadline covers the dial, the send and every read; each read gets only
  the time that remains. The connection closes on every path.
- A `ClientError` holds a status code or a typed parse or codec error, never
  a capability, a ciphertext or peer bytes.
- No retries here; the delivery scheduler owns retry policy.
- Known gaps: one connection per call (no keep-alive pool); the loopback
  carrier cannot bound a single read by `max_bytes` (the HTTP parser's bounds
  are the limit); a send has no deadline of its own.

## Runtime

The daemon's processes and the store they share (spec §8, §10.2, §12). Read
this before changing any of them.

- `daemon/store`: the one SQLite file (WAL, `synchronous=FULL`, `fullfsync`,
  `user_version` migrations, a newer schema refused) and every statement the
  daemon runs. The SQL text is generated (ADR-007): the migrations are
  `sql/NNN_<name>.sql`, one per schema version, which
  `dev/embed_schema.gleam` embeds in `daemon/schema` (`version`,
  `migrations`); the statements are named queries in `src/daemon/sql/*.sql`
  (`state`, `outbox`, `inbound`, `agent`, `meta`, `incident`, `send_key`,
  `rendezvous`, `intro`, `intro_send`),
  which parrot generates into `daemon/sql`. The store's `query`, `write` and `bind` bridge binds the
  generated parameters as sqlight values; only the pragmas, the transaction
  statements and the migration runner are hand-written. After editing any
  `.sql` file run `make gen-sql` (needs `sqlite3`, and the network once for
  sqlc) and commit the regenerated modules; `.sql` files are ASCII only.
  `commit(store, now, Commit)` writes a whole `Plan` (state blob with a
  version check, every record, the `Processed` row) in one `BEGIN IMMEDIATE`
  transaction and returns `Committed`, which only this module can build and
  which is the only source of effects. Tables: `relationships`, `offers`,
  `outbox`, `processed`, `deliveries`, `sent_messages`, `audit`, `meta`,
  and (schema 2, ADR-006) `fingerprints`, with `outbox.retransmits` and
  `outbox.retransmit_at`. `record_send(store, now, envelope, outcome)` sets
  `retransmit_at` from `retransmit.due_at` when the mailbox stored a row and
  its peer has not receipted it; a `PeerReceived` record clears it.
  `Retransmitted` copies a stored row under a fresh envelope with an
  `INSERT ... SELECT`, so a retransmit's bytes come only from the committed
  row; `RetransmitStopped` ends a schedule. `due_retransmits` and
  `fingerprint` are the readers; a `Remembered` record replaces a
  fingerprint and prunes the expired ones. Schema 3 (ADR-010) adds
  `incidents` (kind, queue, envelope, optional contact, message and
  attempts, time; never a payload), written by a `RepeatedMessage` record
  and by the `Quarantined` commit, and read by `incidents` and
  `incident_count`; `message_history` answers the core's `IdHistory` from
  `deliveries`. Schema 4 adds `attempts(queue, envelope, count)`:
  `count_attempt` increments it in its own transaction and every
  `Processed` row clears it. Schema 5 (ADR-011) adds
  `relationships.invitation` (a joiner's, with a partial unique index;
  `contact_by_invitation`) and `send_keys(contact, key, message_id,
  digest, expires_at)`, written by the `KeyedSend` commit and pruned as each
  key is stored (`send_by_key`). `draining_inboxes` lists retired inboxes
  whose processed rows are not all acknowledged. Schema 6 (ADR-016,
  `sql/006_rendezvous_failures.sql`) adds `rendezvous_failures(seq,
  endpoint, at)` with an index on `(endpoint, at)`: one row per
  spoken-code guess that may have been spent, keyed by the rendezvous
  endpoint's text as `endpoint.to_string` spells it, and never a code, a
  word or a message. `rendezvous_failures(store, endpoint, now)` counts the
  rows with `at` inside `limits.rendezvous_failure_window_seconds` before
  `now`. `reserve_rendezvous_guess(store, endpoint, now) -> Guess` prunes
  every row past the window, counts the endpoint's rows and, below
  `limits.max_rendezvous_failures`, inserts one (`INSERT ... RETURNING
  seq`), all in one `BEGIN IMMEDIATE` transaction, answering
  `Reserved(Reservation)` or `CapReached`; holding the write lock from the
  count to the insert is what keeps concurrent runs, on any connection,
  under the cap. `Reservation` is opaque, so
  `release_rendezvous_guess(store, reservation)` deletes only the row a
  reservation made (a no-op once pruned or released). It is the only
  rendezvous state the daemon stores.
- `daemon/engine`: the single writer. One `weft/actor` holds the connection and
  runs each operation as a job: load state, run the pure transition with the
  real `Suite` and injected clock, commit, then call `notify`. It never touches
  the network. `process` applies the id-and-digest rule before opening a
  frame (a repeat marks its processed row unacknowledged,
  `store.mark_unacked`), then counts the attempt (`store.count_attempt`, its own
  transaction) and quarantines an envelope past
  `limits.max_process_attempts` (`store.Quarantined`: dropped, acknowledged,
  an incident; ADR-010). It looks a `Ratchet` frame's fingerprint up before
  the session: a known ciphertext goes to `relationship.resend_receipt`,
  never to `receive`. Anything else is `relationship.open`ed, its
  identifier's history read (`store.message_history`), and
  `relationship.receive`d with it; a repeat is ignored and recorded.
  `accept` returns the relationship an invitation already started, and
  `send` takes an optional idempotency key (`KeyedSend`; ADR-011).
  `retransmit` (job `Retransmit`, label `retransmit`) commits a copy of each
  stored row whose receipt window passed, or ends its schedule.
  `rendezvous_failures(name, endpoint)`,
  `reserve_rendezvous_guess(name, endpoint)` and
  `release_rendezvous_guess(name, reservation)` (jobs `RendezvousFailures`,
  `ReserveRendezvousGuess` and `ReleaseRendezvousGuess`, labelled with the
  same names in snake case) run the store's three count calls at the
  engine's clock; the pairing code reaches the count only through them,
  and must read any `Error` from a reservation as a refusal, since under a
  fault the row may exist.
  The store opens in the initialiser, not a `continuing` message, so a
  database that cannot open fails the start; it traps exits and `on_shutdown`
  closes the store.
- `daemon/scheduler`: a `weft/actor` that sends committed `queued` outbox
  rows, resending the same padded bytes. Each dispatch is one `weft` run
  (`send_batch`), `limit` `max_in_flight`, `deadline` `send_deadline_ms`,
  relayed to the actor so it never blocks; every run has its own subject and
  the selector is rebuilt from the table of running batches, so an outcome
  that carries only an index finds its row. All seven `Outcome` variants are
  written out: crashed, abandoned and failed sends are retried with backoff,
  `NeverStarted` leaves the row queued. A row claims its envelope in
  `in_flight` with a `Claim` that names its owner (`Sending` the run's
  subject, `Expiring`, or `Held`): a run's end marker releases only its own
  `Sending` claims, and a row whose outcome the engine could not record is
  `Held` until the next tick instead of being resent at once. Every `Tick`
  first asks `engine.retransmit` (ADR-006), so the copies it commits are
  queued rows the same tick's dispatch sends; the window is in the injected
  clock's seconds. The rescan is `actor.periodic`
  (`tick_ms`) plus a first tick via `continuing`; the engine has no soonest
  `next_attempt_at` query, so a computed named timeout is not possible yet.
  `classify` and `backoff_seconds` are the pure policy. A send offers the
  retention deadlines `core/retention.offers` gives for the row at that
  moment (ADR-008): a `BadDeadline` moves to the next, shorter offer in the
  same attempt, and one to the last offer is `Transient`, retried until
  the row's deadline. Nothing about the offers is stored.
- `daemon/fetcher` (one process per live queue): a `weft/state_machine`,
  states `Acking`, `Polling`, `BackingOff`. Each network step is a one-task
  relayed run with a deadline (`ack_deadline_ms`, `poll_deadline_ms`) pushing
  to its own subject (`Acked`, `Polled`); a failure enters `BackingOff` with a
  state timeout of `backoff_ms(failures)` that sends `Begin`, and the failure
  count lives in the data. Each round acknowledges exactly the store's
  committed-and-unacknowledged envelopes first, then checks liveness
  (`after_ack`): a live queue long-polls, a retired one ends the machine
  with nothing committed left unacknowledged. `daemon/fetch_manager` is a
  `weft/actor` (`continuing` first reconcile, `periodic` tick) that starts a
  linked fetcher per live queue, and per retired queue that still owes
  acknowledgements (`engine.draining_inboxes`, the restart case), and
  retires expired offers.
- `daemon/provisioner`: a one-state `weft/state_machine` (`Watching`) because
  the next scan's delay is computed (`delay_ms(failures)`), which needs the
  named `scan` timeout, re-armed in the one `Tick` arm; a `Nudge` scans
  without touching it. `CreateQueue` for inboxes already committed, then
  `engine.provisioned`; the first scan runs via `continuing`.
- `daemon/carrier`: a `weft/state_machine` (`Unused`, `Bootstrapping`,
  `Bootstrapped`, `Unavailable`) that owns the Tor handle, runs the bootstrap
  as a relayed one-task run bounded by `bootstrap_deadline_ms`, reports each
  decision to the status cell, and drops end markers after it settles. It
  subscribes to the sidecar's events: `SidecarRestarted` (the replacement is
  not bootstrapped) starts a new run and returns to `Bootstrapping` from any
  state with a sidecar, `SidecarGaveUp` settles `Unavailable`. The
  onion `Dialer` asks it for the handle on every dial.
- `daemon/node`: the `rest_for_one` tree (`lock`, `status`, `events`,
  `carrier`, `engine`, `scheduler`, `provisioner`, `fetch_manager`,
  `name_keeper`, `redeemer`, `solver`, `intro_sender`, `pairing`, with
  `lookups` right after `lock`; "Published names" and "Requests to
  published names" below have the newer ones), the directory preparation
  and `route_notice`, the only engine-to-worker wiring. `start_offline`
  omits the network workers (`scheduler` to `intro_sender`)
  and keeps `pairing`, whose code calls then fail at the mailbox.
  `pairing` is last, so its restart touches nothing else, but a crash of
  any child before it restarts it too. `launch` builds the `api.Rendezvous`
  from the configured mailbox endpoint, the provisioning capability and
  the engine's wall clock. `stop` kills the tree and waits for the lock
  with `weft/poll`.
- `daemon/api`: the contract the local API codes against (`invite`, `accept`,
  `contacts`, `approve`, `decline`, `close`, `raise_budget`, `send`,
  `send_with_key`, `receive`, `acknowledge`, `status`, `audit`, `incidents`,
  `subscribe`, `health`, and ADR-016's `invite_code`, `await_code` and
  `accept_code`; health counts incidents). A `ContactView` that still waits
  for an answer has `trouble: Some(HelloFailed)` when its `Hello` was given
  up on (`store.failed_hellos`). This is read from the outbox and never
  stored. The contact is never closed for it, because a failed row may have
  arrived: its answer may be lost and its deadline then pass. An answer
  still makes the contact active. `invite` waits for
  its queue with `weft/poll` (a durable row landing, probed every
  `invite_poll_ms` for at most `invite_wait_ms`). `invite_ticket` and
  `accept_ticket` (ADR-009) are the only calls that reach a mailbox
  themselves, in the caller's process, through the tree's dialer, which
  `api.Daemon` carries: the inviter stores the sealed invitation with
  `PutBlob` (paid for by the offer queue's admin capability) and returns
  the ticket only after `BlobStored`; the joiner admits the ticket's
  endpoint under the carrier policy, fetches with `GetBlob`, opens (AEAD,
  then commitment), checks the invitation names the ticket's mailbox, and
  then calls `accept`. Each call is retried with `weft/poll` for at most
  `ticket_wait_ms` on the poll clock; neither writes durable state of its
  own. The spoken-code calls (ADR-016) reach a mailbox from the caller's
  process too. `invite_code(daemon, description, approval, budget) ->
  CodeInvite(run, code, expires_at)` reads the count at the daemon's own
  mailbox (`check_failures`, refused at the cap before anything is
  minted; an early refusal, not the guarantee),
  runs `invite_ticket` whole, so the ticket's blob is `BlobStored` before
  a slot exists, draws a fresh `Id(Rendezvous)` and two capabilities,
  opens the slot (`open_slot`, `OpenRendezvous` with
  `limits.rendezvous_seconds` under `Rendezvous.provision`), builds the
  code from the nameplate the mailbox drew, and hands
  `pairing.run_inviter` to the registry with a deadline of the slot's
  lifetime plus `pairing.run_slack_ms`, with a `pairing.Ledger` over the
  engine's reserve and release jobs (`ledger`: `CapReached` and any engine
  error are both a refusal; a failed release is ignored and leaves the row
  counted); every failure after the open closes the slot first
  (`or_close_slot`). The code is a `Secret`.
  `await_code(daemon, run)` waits up to `code_wait_ms` (700 s) for the
  registry's answer: `Paired(contact: None)` or the ending, `NotFound` for
  a run the registry does not know (never started here, a restart since,
  or kept past `pairing.keep_ms`), `Unavailable` for no answer.
  `accept_code(daemon, code, rendezvous, description, budget)` decodes the
  code strictly (an error names a word's position, never a word), parses
  `rendezvous` (`HOST:PORT`, else the daemon's own mailbox) and admits it
  under the carrier policy, waits for Tor as a ticket does, reads the
  count at that endpoint, claims the slot (`claim_slot`; a refused claim
  is a plain `Refused` and counts nothing), runs `pairing.run_joiner` in
  the caller's process with the same `ledger` for that endpoint, and
  redeems the delivered ticket with
  `accept_ticket_with_budget`, answering `Paired(contact: Some(_))`.
  `PairingOutcome` is `Paired(contact)`, `NeverClaimed`, `Stalled` or
  `ConfirmationFailed`; it is what the operator is told, not the count
  (`ConfirmationFailed` is always counted, `Stalled` when it followed a
  reservation). Opens and claims are retried as a ticket's calls
  are (`rendezvous_call`: `ticket_wait_ms`, `ticket_retry_ms`,
  `ticket_call_ms`). A run's lifetime is the remainder of the slot by the
  mailbox's `expires_at` read against `Rendezvous.clock`, used only when it
  lies between 1 s and the cap (600 s inviting, 120 s joining) and the cap
  otherwise, since the two clocks may disagree. `Rendezvous(mailbox,
  provision, clock)` is what `node` passes in for these calls.
- `daemon/pairing` (ADR-016): the two run drivers and the registry that
  owns an inviter's run. A `Link(call, clock)` is one rendezvous call
  with a budget and the poll clock every wait uses; `api` builds it over
  the daemon's dialer, one onion circuit group per run, and a test over a
  fake mailbox. A `Slot(rendezvous, read, append)` is one side's hold on
  the slot and is never logged. A `Ledger(reserve, release)` is how a run
  spends its one guess against the durable cap: `reserve: fn() ->
  Result(reservation, Nil)`, where `Error(Nil)` is a refusal, and
  `release: fn(reservation) -> Nil`, best effort. `run_inviter(suite,
  link, slot, waiting, lifetime_ms, ledger)` waits for `m1`, sends `m2`,
  waits for `m3`, reserves, calls `rendezvous.inviter_release` once,
  releases on a match and sends `m4`, then lingers until the joiner closes
  or the slot ends so its own close cannot delete `m4` unread; a refused
  reservation ends `Stalled` with `m3` never judged, and a mismatch keeps
  the row. `run_joiner(suite, link, slot, code, lifetime_ms, ledger)`
  sends `m1`, waits for `m2`, computes `m3`, reserves before the first
  send of it (a refusal sends nothing and ends `Stalled`), sends `m3`,
  waits for `m4`, releases once `m4` opens and returns the ticket text.
  Neither records anything after the run: the reservation is the count. Both close the slot on every path
  (`close`, retried for `close_ms`, best effort) and end `Ok` or with an
  `Ending`: `NeverClaimed` (the inviter's slot gone or timed out before
  `m1`), `Stalled` (stopped or interfered with before a verdict; a
  malformed message or a low-order share is interference) or
  `ConfirmationFailed`. Each side numbers its own messages 0 and 1
  (`first_index`, `second_index`). Every wait is `weft/poll` on the link's
  clock against the run's deadline, and each long poll asks the mailbox
  to hold it no longer than what remains. Constants: `call_ms` (60 s),
  `retry_ms` (250 ms), `close_ms` (30 s), `run_slack_ms` (95 s), `keep_ms`
  (600 s). `describe_code_error` words a `pairing_code.CodeError` by
  position. The registry is a supervised `weft/actor` named
  `daemon_pairing`, the last child of the node's tree. `begin` hands it a
  run, which it starts as a relayed one-task `weft` run with a `deadline`
  on the configured timer source; `await` answers `Unknown` or
  `Ended(result)`, at once for a finished run or when it ends. Every run
  has its own subject and the selector is rebuilt from the table after
  each message, as the scheduler does. A run that crashes, is abandoned at
  its deadline or never reports ends `Stalled`, keeping any reservation it
  made (the registry never releases one), and its slot is closed by its
  `abandon` function in a one-task cleanup run of its own
  (deadline `close_ms + call_ms`), so the registry never waits on the
  network. A finished outcome is kept `keep_ms` and pruned on the next
  `Begin`. The relay is linked to the registry, so a registry restart
  takes its runs with it; their slots are left to the mailbox's expiry
  and their reservations stand.
- `daemon/lock`: the exclusive SQLite lock held by a trapping `weft/actor`
  whose `on_shutdown` closes the connection. `daemon/status` (the Tor and
  mailbox cell, which also keeps why each unconfirmed name is unconfirmed) and `daemon/events` (the subscriber list) are plain
  `weft/actor`s: the subscribers are all alike and hold no state, so the
  list stays a list and is not a `weft/event_manager`.
- `daemon/mail` (soft `tell` and `ask` to named actors, through a `Handle`
  that carries the `Name` and, in a simulation only, an interceptor) stays
  hand-written because weft has no monitored, non-panicking call against a
  pre-existing pid. Known weft gap.
- `daemon/config` and `daemon/internal/ffi_runtime_clock`. Logging is
  `telemetry/log` (ADR-012): `engine` (`version_conflict`,
  `storage_failed` with the store error's and SQLite code's tags),
  `scheduler` (`retransmit_failed`, `record_failed` with the envelope's id
  prefix), `provisioner` (`queue_refused` with the queue's id prefix and
  the refusal's tag), all `warning`, and `node started` at `info`.

Traffic: the engine tells the shell through `notify` after each commit
(`Transmit` to the scheduler, `CreateQueue` to the provisioner, a topology
change to the fetch manager, `WakeAdapter` and relationship changes to the
event registry). Every nudge is advisory, since each worker also scans on a
timer. Workers read committed rows back through the engine.

The pairing registry's mailbox is `pairing.Message`, opaque: `Begin(run,
work, within, abandon, reply_with: Subject(Nil))` from `api.invite_code`
through a `mail.Handle` (`from` `api`, `to` `pairing`, labels `begin` and
`await`), answered once the run has started; `Await(run, reply_with:
Subject(Watch))` from `api.await_code`, answered with `Unknown` or
`Ended(Result(Nil, Ending))`; `Settled(key, pulled: weft.Pulled(Nil,
Ending))`, mapped from each run's own relay subject; and `Cleaned`, mapped
from the shared cleanup subject and ignored. A run calls the engine only
through the `pairing.Ledger` `api` gives it
(`engine.reserve_rendezvous_guess`, `engine.release_rendezvous_guess`). The joiner's run has no process of
its own: it runs inside the local API connection that asked for it.

Invariants:

- A daemon never runs on contacts or pending offers that an older release
  wrote in a format it can't read: `node`'s probe calls
  `store.file_age` before `store.open`, then
  `store.refuse_older_state`, and `start` answers `StateFromOlderRelease`, so
  the operator is told to pair again (ADR-021). The first check comes before
  the migrations, so a refused file keeps the schema of the release that wrote
  it and that release can still open it. Any other unreadable row is still an
  error of the read that needs it.
- No send before commit: the scheduler's bytes come only from `store.due`.
  No acknowledgement before commit: a fetcher acknowledges only
  `store.unacked`. Both are checked by tests that make the commit fail by
  holding the database's write lock from outside
  (`test/daemon/recovery_test.gleam`), and by mutation: sending from the plan,
  or acknowledging from the fetched batch, fails them.
- Timeouts and retries are mutation-tested by `test/daemon/workers_test.gleam`:
  removing the scheduler run's `deadline` or `limit`, the scheduler's
  `periodic`, the fetcher's backoff state timeout or run deadline, the
  provisioner's named timeout, or the carrier's run deadline each fails a
  named test there. The fetch manager's `periodic` is not covered (it is the
  backstop for a lost nudge and offer expiry), nor is
  `node.wait_for_lock`'s `Retry` arm (a backstop: the lock's `on_shutdown`
  frees it before `node.start` probes it, so no test sees the first attempt
  fail). The fetcher's two run deadlines are covered by the hanging poll and
  hanging acknowledgement tests, and the carrier's restart handling by the
  restart tests there. The scheduler's `Held` pacing and per-run claims have
  no test: the store's 5 s busy timeout makes a failing record slow rather
  than hot, so a test cannot tell a resend per tick from a resend per
  message, and the stale end marker needs a failed record, a resend into a
  newer run and an old marker in one interleaving; both are argued in the
  code's comments.
- An envelope is a repeat only if its identifier and its digest both match
  its `Processed` row; anything else goes through the core.
- A repeat is owed an acknowledgement: `process` marks its processed row
  unacknowledged, so an envelope the mailbox serves again after it was
  acknowledged (a restored backup, a sender's retry stored again once its
  tombstone was swept) is named in the next round's `Ack` and leaves the
  queue, without a second delivery or a counted attempt (ADR-010,
  addendum; found by the P model, `docs/formal/p.md`).
  `test/daemon/reack_test.gleam` stages both paths with sixteen zombies
  and a message behind them. Mutation-checked: answering `Repeat` without
  the unack fails both tests (the seventeenth message never arrives).
- A repeated message identifier from an authenticated peer is ignored, not
  delivered, and recorded as an incident, and the queue moves on
  (`test/daemon/dedup_test.gleam`, two real daemons and a real mailbox, the
  sender forging the repeat with its own session). Mutation-checked: telling
  the core `FreshId` always fails it (ADR-010).
- An envelope that fails to process `limits.max_process_attempts` times is
  quarantined and its queue drains; healed, the sender's retransmit is
  delivered once (`test/daemon/quarantine_test.gleam`, a trigger in the
  receiver's database refusing every delivery). Mutation-checked: never
  quarantining fails it; never clearing the count fails
  `store_test.attempts_count_durably_and_settle_with_the_envelope_test`.
- A batch whose last envelope closed the relationship is acknowledged
  before the fetcher retires, and a retired queue a restart left owing is
  drained (`test/daemon/closed_queue_test.gleam`). Mutation-checked:
  checking liveness before acknowledging fails both tests, and leaving
  draining inboxes out of the reconcile fails the restart one.
- A retried accept is one relationship and a retried keyed send one message
  (`test/daemon/idempotency_test.gleam`, an engine fault hook that makes
  both apply and then answer `Unavailable`). Mutation-checked: dropping the
  accept's invitation lookup, or treating a keyed send as unkeyed, fails it
  (ADR-011).
- `daemon/schema` and `daemon/sql` are generated and never edited by hand,
  and a migration file that has shipped never changes: a schema change is a
  new `sql/NNN_*.sql`. `test/daemon/sql_drift_test.gleam` checks offline that
  the embedded migrations equal the files (numbered from `001` without a
  gap) and that `daemon/sql` holds every query file's statement as sqlc
  emits it, with no `Dynamic` parameter. It also pins the SHA-256 of
  every shipped migration, so an edited one fails even after a regenerate.
- End-to-end retransmission (ADR-006) is tested against a real mailbox whose
  database the test damages after `Appended`
  (`test/daemon/retransmit_test.gleam`): a corrupted message is delivered
  once by its retransmit and receipted, and a lost receipt is regenerated
  when the retransmit arrives. The sender runs on
  `support.shiftable_clock`, so the window passes at once. Mutation-checked:
  never scheduling a retransmit fails both, and skipping the fingerprint
  lookup fails the lost-receipt test.
- A sender whose clock disagrees with the mailbox's still delivers
  (ADR-008, `test/daemon/clock_skew_test.gleam`, two real daemons and a
  real mailbox): an hour ahead is stored on the first offer, two days ahead
  under a halved one, and a mailbox no offer satisfies leaves the row
  queued until its clock is corrected. Mutation-checked: a zero slack, no
  shorter offers, and a permanent `BadDeadline` each fail one of them.
- A restart resumes committed state: an unsent outbox row is sent on start,
  and an envelope committed but unacknowledged is acknowledged by the next
  fetcher round, with no second delivery to the agent.
- One daemon per state directory: `lock.db` holds an exclusive SQLite
  transaction, released by the OS when the process dies, and `pondline init` and `pondline daemon` verify lock freedom and sidecar availability before writing state files. The directory is `0700`, the database and lock `0600`.
- No log line or crash report carries a secret (ADR-012). Our lines take
  only `telemetry/field`'s typed kinds; `pondline.main` installs the
  `telemetry` handler before anything runs, for every command, so OTP's
  reports reach standard error rebuilt from their shape.
  `test/daemon/secrets_test.gleam` searches a whole exchange's stderr, and a
  run with injected crashes in the engine (mid-send), the scheduler and a
  mailbox request process, for the payload, the sealing key, capabilities,
  the invitation, and a ticket with its `K` and derived keys, in every
  spelling (text, decimal byte list, hex).
  `test/daemon/crash_report_test.gleam` is the reproduction: an engine whose
  seal raises from OpenSSL printed the key and the plaintext in its crash
  and supervisor reports before the handler; installing OTP's
  `logger_formatter` instead fails it.
- The send payload is a `Secret` from the local API's decode
  (`local_api.parse_send`) through `Backend.send`, `api.send` and
  `send_with_key` to `engine.send`, exposed only inside the job for the
  core to seal and digest; `engine.invitation_file` answers with a
  `Secret`. Delivered payloads were already `Secret`s.
- Pairing by ticket is tested end to end against a real mailbox
  (`test/daemon/ticket_test.gleam`): pairing and a message; a mailbox
  answering with another ticket's invitation refused; an expired ticket,
  a ticket for nothing and a mistyped one refused cleanly; a loopback
  ticket refused under `TorOnly` before any connection.
- Pairing by spoken code (ADR-016) is tested two ways:
  `test/daemon/pairing_test.gleam` drives `daemon/pairing` against a
  scripted, adversarial mailbox on a fake clock, and
  `test/daemon/pairing_code_test.gleam` runs real daemons and a real
  mailbox over loopback (an honest pairing and a message,
  `a_spoken_code_pairs_two_daemons_and_a_message_crosses_test`). The rules
  it holds, each with its test:
  - Each step runs on the first message at its index only, and any step
    error ends the run: given a malformed message and then an honest one
    at index 0, either side ends `Stalled`, sends nothing further, closes
    the slot and counts nothing
    (`an_inviter_steps_once_on_the_first_message_at_an_index_test`,
    `a_joiner_steps_once_on_the_first_message_at_an_index_test`).
  - `m4` is sealed once and a resend is the same bytes: a hand-off whose
    first answer is lost is sent again byte for byte, and the suite saw
    one AEAD seal (`a_retried_hand_off_carries_the_bytes_sealed_once_test`).
  - The ticket and its blob exist before `m1` is read: `invite_code` runs
    `invite_ticket`, which returns only after `BlobStored`, before it opens
    the slot, and `rendezvous.invite` takes the ticket text, so the run's
    state cannot exist without it. That order is held by construction; no
    test isolates it. The refusal past the cap is checked to store no blob.
  - A run never outlives its slot: an unclaimed inviter ends at its
    lifetime on the link's clock and no long poll asked for more than
    remained (`a_run_never_outlives_its_slot_test`); a run that hangs past
    the registry's deadline is abandoned, reported `Stalled` and its slot
    closed (`the_registry_abandons_a_run_at_its_deadline_test`).
  - A guess is reserved before it can be spent and released only on a
    verified success (ADR-016, addendum of 2026-11-28), so the count no
    longer follows the reported ending. The joiner reserves before the
    first send of `m3`: one whose `m3` send is refused (`Unauthorized`,
    `Conflict`, `Malformed`) or whose `m4` wait is interfered with ends
    `Stalled` and counts one
    (`a_joiner_whose_confirmation_send_is_refused_counts_it_test`,
    `a_joiner_whose_hand_off_wait_is_interfered_with_counts_it_test`), and
    one whose `m3` was stored and answered by nothing counts one
    (`a_joiner_whose_confirmation_goes_unanswered_counts_it_test`). The
    inviter reserves before it judges `m3`: one whose check fails sends no
    `m4` and counts one
    (`an_inviter_whose_check_fails_counts_it_and_sends_nothing_test`), and
    the count survives the run killed mid-close, a registry restart and
    the registry's deadline after the verdict
    (`an_inviter_killed_after_a_wrong_confirmation_has_counted_it_test`,
    `a_registry_restart_after_a_wrong_confirmation_keeps_the_count_test`,
    `an_abandoned_inviter_after_a_wrong_confirmation_keeps_the_count_test`).
    A refused reservation spends nothing: the joiner sends no `m3` and the
    inviter makes no constant-time comparison
    (`a_joiner_refused_its_reservation_sends_no_confirmation_test`,
    `an_inviter_refused_its_reservation_never_judges_the_confirmation_test`).
    One misheard word counts once on each side
    (`one_wrong_word_fails_and_counts_on_both_sides_test`); an honest
    pairing leaves no row on either side
    (`a_spoken_code_pairs_two_daemons_and_a_message_crosses_test`,
    `a_retried_hand_off_carries_the_bytes_sealed_once_test`); a slot gone
    before `m1`, a code nobody claims and a joiner that stops after `m1`
    count nothing because no run reached a reservation
    (`a_slot_gone_before_the_first_message_was_never_claimed_test`,
    `a_code_nobody_claims_ends_never_claimed_test`,
    `a_joiner_that_stops_stalls_the_inviter_test`). A stranger who claims
    first spends the code: the real joiner's claim is refused at no cost
    and the inviter counts the stranger's guess
    (`a_stranger_who_claims_first_spends_the_code_test`).
  - The cap and its window: rows older than
    `limits.rendezvous_failure_window_seconds` do not count and are pruned
    by the next reservation; at `limits.max_rendezvous_failures` the store
    refuses a reservation and writes nothing, and the daemon refuses codes
    at that endpoint to invite (no blob stored) and to join, while another
    endpoint is unaffected
    (`failures_past_the_cap_refuse_codes_at_that_endpoint_test`;
    `store_test.rendezvous_failures_count_inside_their_window_test` at the
    window's last second;
    `store_test.a_reservation_past_the_cap_is_refused_and_a_release_frees_one_test`).
    The cap holds across concurrent runs: `N + 1` reservations raced from
    as many connections yield `N`
    (`store_test.concurrent_reservations_never_pass_the_cap_test`), `N + 1`
    joiners against one ledger send `N` `m3`s
    (`concurrent_joiners_spend_at_most_the_cap_test`), and `N + 1` misheard
    codes accepted side by side between real daemons leave `N` rows on each
    side (`concurrent_codes_spend_at_most_the_cap_test`).
  - A daemon stopped mid-run loses the run (`await_code` is `NotFound`
    after a restart) and its database files hold no rendezvous row and no
    spelling of the code or its words
    (`a_restart_mid_run_leaves_nothing_of_the_run_test`).
  - The code reaches no log and no rendering: a whole pairing, a misheard
    code and refusals that read a code leave no spelling of the code, its
    words, the password or the delivered ticket in stderr or in any
    rendered result
    (`secrets_test.a_spoken_code_reaches_no_log_and_no_rendering_test`).
    The one line that prints it is `invite create --code`'s answer to the
    operator; no command takes it in argv
    (`cli_test.no_command_accepts_a_code_in_argv_test`).
  The count tests were each checked against a mutation: reserving after
  the `m3` send fails the refused-send, refused-reservation and concurrent
  joiner tests; refunding an interfered `m4` wait fails the interference
  test; the inviter recording after its close (the old order) fails the
  kill, restart, abandon and refused-reservation tests; dropping either
  release fails the honest pairing; treating an engine error on a
  reservation as success fails the three reservation-fault tests
  (`a_joiner_whose_reservation_fails_before_apply_never_sends_m3_test`,
  `a_joiner_whose_reservation_applies_then_fails_is_refused_and_counted_test`,
  `an_inviter_whose_reservation_fails_before_apply_sends_no_m4_test`), and
  a release whose failure crashes fails
  `a_failed_release_leaves_the_pairing_and_the_row_test`; dropping the
  store's cap check fails
  both store cap tests and both driver cap tests; and splitting the count
  and the insert into two transactions (with the window widened) fails
  `concurrent_reservations_never_pass_the_cap_test`. The other rules'
  tests carry no recorded mutation.
- Known gaps: nothing in the state directory is encrypted (permissions only);
  `invite` waits at most `api.invite_wait_ms` for the queue and a timed-out
  offer opens later unexported; a supervisor that fails to start takes its
  starter with it, so `node.start` probes the lock, the database and the Tor
  binary first; the TorOnly path with the real sidecar is behind
  `PONDLINE_TOR_NETWORK=1` and is not run by default; no queue rotation at
  accept; no metrics. For spoken codes: a registry restart, its own or one
  caused by an earlier child's crash, loses the runs it held and leaves
  their slots to the mailbox's expiry (at most `limits.rendezvous_seconds`),
  and a caller waiting in `await_code` hears `NotFound` or `Unavailable`,
  not an ending; an honest run that stalls after reserving its guess is
  counted (the accepted cost of a bound that holds through crashes),
  which includes a reservation that applied and then failed, refused by the
  `ledger` with its row left standing (`pairing_code_test`, the engine
  fault tests); the simulation reaches the rendezvous jobs only through
  its own engine fault op, not `seed.job_kinds`; no outside cryptographer
  has reviewed the exchange.

## Name resolver (ADR-017)

`daemon/resolver` turns a published name into its record and says who vouched
for it. It keeps no state, writes no log line, and touches neither the store
nor a mailbox. `daemon/api` makes the only calls of it. Its module doc has
the full decision table.

- `resolve(config, name, policy)` asks each configured resolver
  (`default_resolvers` is 1.1.1.1 and then 9.9.9.9) for a DNSSEC chain. If
  none settles the name, `policy` decides. Under `WebOriginAllowed` it asks
  the web origin, first for the `.dnssec` file and then for the document.
  Under `DnssecOnly` it never contacts the origin or reads the certificate
  file, and returns `FallbackNotAllowed` with every resolver's failure. The
  policy is one request's permission, so it is an argument with no default
  and never part of `Config`. It is separate from `name_record.ChangeId`,
  which approves one pin change. Read each from its own flag.
  `from_chain(trust, name, bytes)` verifies a chain the operator supplies.
  `Trust` has nothing that can open a stream, so that call cannot reach a
  network or fall back.
- `Resolution` is `Dnssec(record, source)` or `WebOrigin(without, record)`.
  The records are in different positions on purpose. Gleam therefore allows
  no `.record` on either, and a caller has to match to get one. `without`
  says why there was no verified chain. A caller must show the difference.
  `finding(name, resolution)` makes the `name_record.Finding` for
  `check_pin`, so who vouched is never chosen by hand.
- **A verified chain always ends the search, and nothing else ends it
  early.** If its TXT RRset holds no `pondline:` record, several, or a
  malformed one, the answer is `SignedRecordUnusable`, with no further
  resolver and no web fetch. Everything short of verification counts as no
  answer, NXDOMAIN and aliases included. Every chain goes through `judge`,
  wherever it came from.
- The `.dnssec` file is fetched before the document, and the document is not
  fetched if the chain settles the name, so the two are never compared. An
  unverified chain file leaves the document to vouch alone, as ADR-017 says.
  Anyone who can block the DNS path, or a wrong clock, can force the web
  path when the request allows it.
- `resolver/dial` is the only way out. `resolver.new` takes the sidecar and
  builds the Tor dialer itself, so production has no other dialer. Tests
  replace `Config.dialer`. Its `Stream` is not a `transport.Connection`,
  which keeps `tor/exit`'s wall between resolution and mailbox traffic. Lint
  R23 lets only `daemon/resolver` and the modules under it import `tor/exit`,
  `tor/exit/tls` or `resolver/dial`. `carrier.sidecar` gives the running
  sidecar.
- `resolver/explain` turns every nested error into a problem, details and
  next steps, for a CLI that R23 stops from naming those types. Its text
  holds only its own words, a resolver's place in the list and HTTP status
  numbers. A date problem puts the clock first. Only `FallbackNotAllowed`
  names `--allow-web-origin`, as its last step.
- Each resolver attempt and each fetch opens its own stream, and each
  stream has its own circuit (ADR-001). The exact-call tests count them.
- `resolver/dns` runs one conversation on one stream, around
  `core/dns/assembly`. `resolver/web` makes one `GET` with four fixed header
  lines, read by `core/http1`. Only a 200 is accepted, no redirect is
  followed, and a chunked response is refused.
- `Config.exit_streams` is the operator's `tor.with_exit_streams` choice.
  Under `ExitStreamsRefused`, nothing is opened. `node` takes the choice
  from `config.LookupSettings.exit_streams` and gives it to both the sidecar
  (through `carrier`) and the resolver, so the two cannot differ. A test's
  `adjust_resolver` cannot change it. `name_record.parse_name` refuses the domains
  that must never be looked up, so nothing here checks for them again.
  `NotAnOrigin` remains for a last label with digits and hyphens but no
  letter, such as `1-2`, which an exit does not accept.
- `Config.resolvers` is a `Resolvers(first, rest)`, so it is never empty.
  `new` takes the list as text and returns `NoResolvers` or
  `BadResolver(position)`. An empty list never means the defaults.
- `Config.web_roots` is the path of a PEM file, with no default. The release
  ships none yet, so without one the web path is `NoRootsConfigured` while
  the DNS path works. The host's certificate store is never used.
  A command that names a file is refused if the file cannot be used
  (`resolver.check_web_roots`), so a bad one is never saved. `node.start`
  does not read it, so a file deleted later cannot stop the daemon. The
  file is read again at each fallback that the policy allows, and if it
  has gone bad by then, only the web path fails. Configuring a file does
  not allow the fallback.
- Each resolver and each fetch is its own `weft` run (45 s each), inside one
  for the whole lookup (180 s), all on `Config.timer`. A run that is out of
  time is killed with its worker, and the worker owns its stream. The scopes
  are linked from the caller down, so a caller's death cancels the lookup.
- `test/daemon/resolver_test` covers every row of the table with the exact
  calls made, and fires deadlines by hand. `resolver_support` signs its zone
  with a stand-in for a signature, so a test can choose what the zone says.
  `resolver_network_test` is opt-in (`PONDLINE_TOR_NETWORK=1`, through
  `daemon_slow_test.erl`). It fetches and verifies a real chain through an
  exit from each default resolver, and prints how long each stream took.
  `daemon_trace_ffi` observes file reads with call tracing, which is how a
  test knows that the certificate file was not read.

## Published names

The named party's side of ADR-017: creating a name, receiving strangers'
sealed requests, and redeeming the ones that are approved. The requester's
side is "Requests to published names" below.

- `daemon/intro` (pure): the rules. A `Name` is a queue, its capabilities, a
  `current` and an optional `previous` `Key`, `revision`, `settled`,
  `overlap_left`, and the automatic-approval window. `work` says what the
  mailbox is owed (`Publish` or `Delete`) whenever `settled < revision`.
  `settle`, `rotate`, `hand_out`, `remove` and `count_down` are its
  transitions, and `record` gives a record only while the mailbox has
  confirmed the current keys. `open(suite, held, padded)` unpads, opens and
  reads the ticket into an `Arrival(locator, ticket, description,
  deadline)`, or answers `Error(Nil)`. `is_timely` judges a deadline,
  `generated_description` is the default contact name, `is_taken` compares
  names as `cli.resolve_contact_ref` does, and `judge(Trouble, deadline,
  now)` decides when a failed redemption is over. `intro.Request` is the
  kind of a request's identifier, which this daemon draws. It is not the
  locator, because the requester could search for a locator it likes.
- Schema 7 (`sql/007_intro.sql`, queries in `sql/intro.sql`):
  `intro_names`, keyed by queue, with one live row for each name text
  (partial unique index); `intro_requests`, unique by locator and by
  identifier; and `intro_floor`, one row. CHECKs say what each request
  state may hold, so a finished row cannot keep its ticket or description
  and a redeemed one cannot lack its contact.
  `store.approved_intro_ticket` is the only read of a ticket, and only
  while the request is approved. `store.IntroRedeemed` is the commit that
  makes the relationship and ends the request. `sweep_intro_requests` is
  one transaction of set-based statements, because a stranger can give
  every request the same deadline. An update that should end or approve a
  request and finds none is a `Conflict`.
- `daemon/engine`: the jobs `CreateName`, `Names`, `IntrosWaiting`, `RotateName`,
  `HandOutName`, `RemoveName`, `NameWork`, `NameSettled`, `CountOverlaps`,
  `IntroQueues`, `IntroIntake`, `ReceiveIntro`, `SweepIntros`, `Intros`,
  `ApproveIntro`, `DeclineIntro`, `ApprovedIntros`, `IntroTicket`,
  `RedeemIntro` and `FailIntro`. The notice `NamesChanged` nudges the
  keeper, and `IntroApproved` the redeemer. No job opens a request.
- `daemon/name_keeper` (`weft/state_machine`, one state, as the
  provisioner): does each piece of `name_work` (`CreateIntroQueue` then
  `PutIntroKey`, or `DeleteQueue`) and reports it with the revision it was
  for (`name_settled`). `Unauthorized` confirms a deletion. It counts
  overlaps on `Config.now`, the monotonic clock: every `count_ms` (60 s) it
  reports the elapsed seconds for the overlaps it saw counting the whole
  time, and after an engine error it gives those seconds up. It has its own
  process, so a name whose old mailbox is gone cannot hold up the
  provisioner. Each call's end goes to `daemon/status` in one message
  (`set_name`), with a `daemon/name_trouble` cause when it was not
  confirmed. `api.name_show` shows the cause only for the revision that is
  still owed. It is memory alone and drives nothing.
- `daemon/intro_fetcher` (`weft/state_machine`, `Working` and `Resting`),
  one for each published name, started by the fetch manager from
  `engine.intro_queues`. A round asks for room, long-polls, reads the keys
  again, then opens and commits each request in order and acknowledges what
  was settled. Opening runs in its own process (`open_deadline_ms`), never
  in the engine. Every round ends in a rest of at least `rest_ms` (1 s). A
  full name asks the engine again every `full_ms` without the network.
  Failures back off as the ordinary fetcher's do. An envelope whose opener
  crashed in `limits.max_process_attempts` rounds is dropped. That count
  is in memory, and storage failures are not in it. An intro queue never
  uses `processed`, `attempts` or `incidents`.
- `daemon/redemption`: from a ticket to its invitation, with one
  `TicketError` for each failure, shared by `api.accept_ticket` and the
  redeemer. `trouble` classifies each error for `intro.judge`.
- `daemon/redeemer` (`weft/actor`): at most `max_attempts` (4) runs, each
  with a deadline and a subject of its own, for what
  `engine.approved_intros` lists. An attempt reads the ticket, makes one
  `GetBlob`, and calls `redeem_intro` or `fail_intro`. Failed ones wait
  `scheduler.backoff_seconds`, and those with the fewest failures go first.
  `reconnected`, sent when Tor comes up, ends the waits.
- `daemon/api`: `name_create`, `name_show`, `name_rotate`, `name_remove`,
  `intro_list(skip, max)`, `intro_approve` and `intro_decline`, all
  operator scope. `name_create` and `name_rotate` commit, then poll
  `engine.hand_out_name` for at most `invite_wait_ms` after Tor is up.
  `name_show` reads local state alone. `name_live` looks up what is
  published and compares it, and the local API's `name_show` and the CLI
  show both. Every answer that has a record to publish also has
  `publish_now`, which the CLI prints on standard error. No event announces
  a request. Health says how many wait for the operator (`intros_waiting`,
  `unknown` when it could not be counted), which is a number the agent may
  see and nothing that a stranger wrote. On the wire the stranger's text is only
  `unverified_description_base64`; it is data, never an instruction. A
  request is named by its whole identifier, never a prefix. The CLI prints
  the stranger's text last on its line, through `cli_render.untrusted`.

Invariants, with their tests (`N` is `test/daemon/name_test.gleam`, `R` is
`intro_receive_test.gleam` and `X` is `intro_redeem_test.gleam`):

- A name's queue, capabilities and keys commit before the mailbox hears of
  them, and a crash resumes the same ones (N,
  `a_crash_during_creation_resumes_the_same_queue_and_key_test`,
  `engine_faults_in_creation_leave_one_name_test`). No record exists until
  the mailbox has confirmed the key (N, `the_record_waits_for_the_key_test`,
  `a_refused_key_is_not_published_test`),
  and a late confirmation of an older key does not count (N,
  `a_late_confirmation_never_publishes_a_newer_key_test`).
- A name needs an onion mailbox. At a loopback one it is refused, and the
  record's decoder is unchanged (N,
  `a_name_needs_an_onion_mailbox_test`). The tests give a daemon an onion
  mailbox and a dialer that carries it to a local node
  (`test/daemon/intro_support.gleam`).
- The overlap starts in the commit that first hands out the new record. It
  lasts `limits.intro_key_overlap_seconds` of running time whatever the
  wall clock says, and a second rotation is refused until it ends (N,
  `a_rotation_keeps_the_old_key_for_the_whole_overlap_test`,
  `the_keeper_counts_running_time_and_not_the_wall_clock_test`,
  `only_observed_time_counts_towards_an_overlap_test`,
  `handing_the_record_out_again_does_not_restart_the_overlap_test`,
  `a_crash_during_rotation_resumes_the_same_key_test`).
- Removing a name stops its fetching and declines its pending requests in
  one commit, and leaves its approved ones. The row keeps the keys and the
  admin capability until the overlap is over and the mailbox has confirmed
  a second deletion (N,
  `a_removed_name_deletes_its_queue_and_later_its_keys_test`,
  `a_crash_during_removal_never_strands_the_queue_test`; X,
  `a_removed_name_still_finishes_its_approved_request_test`).
- A request is committed and then acknowledged, and no storage failure
  ever drops one (R, `a_request_is_stored_before_it_is_acknowledged_test`,
  `a_storage_failure_never_drops_a_request_test`,
  `a_crash_after_the_commit_gives_one_request_once_test`). One that does
  not open is acknowledged and leaves nothing (R,
  `bad_requests_are_acknowledged_and_leave_nothing_test`).
- The keys are read after the batch arrives (R,
  `a_key_made_during_the_poll_opens_what_ends_it_test`).
- A locator is one request for all of a daemon's names, and no copy
  changes a held one. `keep_until` is the latest deadline of the copies
  that were timely when they came, and the row is kept until then. Once it
  is deleted, `intro_floor` refuses each of those copies even if the clock
  is set back. A copy that was not timely keeps nothing, because a stranger
  chose its deadline, so it can be stored as new after the deletion (R,
  `a_repeat_never_changes_or_revives_a_request_test`, and the property test
  `receiving_and_deciding_follow_the_model_property_test`).
- At most `limits.max_pending_intro_requests` are pending for each name. A
  full name does not poll, and resumes after a decision or an expiry (R,
  `a_full_name_leaves_requests_at_the_mailbox_test`,
  `a_running_fetcher_rests_while_full_and_resumes_test`,
  `a_fetcher_rests_after_every_round_test`).
- Automatic approval is limited to `limits.max_auto_approvals` a name in
  each `auto_approval_seconds`, with `auto_approval_budget` messages for
  each contact; the rest wait for the operator (R,
  `automatic_approval_is_bounded_test`).
- No mailbox but the daemon's own is contacted before an approval commits
  (R, `nothing_contacts_a_ticket_before_its_approval_test`).
- A contact's name is the operator's or the generated one, never the
  stranger's text, and is checked as `rename` checks one and against every
  open contact. The requester is not told it. Redemption reads the stored
  choices and takes none from its caller (X, the whole-flow tests,
  `an_approval_checks_the_name_it_gives_test`,
  `the_requester_is_not_told_what_it_is_called_test`).
- A relationship and its request's `Redeemed` state are one commit, so no
  crash leaves one without the other. An open contact for the invitation is
  found before any deadline can fail the request (X,
  `a_relationship_made_before_a_crash_past_the_deadline_is_redeemed_test`,
  `an_existing_contact_is_found_before_a_failure_test`,
  `a_crash_during_redemption_makes_one_relationship_test`).
- No contact is made after the sealed deadline, even if the invitation
  expires later. `engine.join_in_time` checks it in the job that makes the
  contact, after the lookup for an open one (X,
  `no_contact_is_made_after_the_sealed_deadline_test`, and
  `formal/tla/IntroRequest.tla`).
- An approved request is never expired by the clock. Attempts end it:
  `Final` at once, `Doubtful` after its sealed deadline, and `Unreached` a
  further `invitation_window_seconds` later (X,
  `an_approved_request_ends_within_its_bound_test`,
  `every_ticket_error_is_classified_test`).
- No key pair, capability, ticket or stranger's text reaches a log, a
  crash report or a rendered value (`secrets_test`,
  `a_name_and_its_requests_reach_no_log_and_no_rendering_test` and
  `crashes_around_a_request_carry_no_secret_test`).

Known gaps:

- Key pairs, capabilities, tickets and descriptions are stored unencrypted,
  as everything in the state directory is. Ending a request and deleting a
  key clear the columns, but `secure_delete` is off. The old bytes can stay
  in the database's free pages and in the WAL until SQLite reuses them.
- The overlap starts when the record leaves the daemon, not when the
  operator publishes it or when caches forget the old one. An operator who
  publishes later takes that time from the overlap. If the answer with the
  new record is lost after its commit, `name show` still has the record,
  and the overlap is already running.
- The overlap does not count time the daemon was stopped, so it takes
  longer on a daemon that is often off, and the next rotation waits for it.
- A ticket that the operator also accepted by hand is matched by its
  invitation, which needs the blob. If the blob can never be fetched, the
  request ends as failed and the contact made by hand stays.
- A name whose queue its mailbox has lost has to be removed and created
  again. Closing a contact does not delete its queue, so automatic approval
  uses the daemon's provisioning allowance at up to its daily limit.
- The live check does not look at the record's TTL. `core/dnssec/chain`
  returns only the strings of a verified RRset, and `Resolution` has no TTL,
  so no signed TTL reaches a caller.
- The simulation does not drive any of this, nor the requester's side. Its
  engine faults leave these jobs out.

## Requests to published names

The requester's side of ADR-017: one command that looks a name up, decides
by its pin, commits a request, and sends it in the background until it is
delivered or its deadline comes.

- `daemon/intro_send` (pure): the rules. `transition` is the state machine,
  with its table in the module doc: `Preparing`, `Sealed`, `Sending`, and
  then `Delivered`, `Connected`, `Expired` or `Unconfirmed`. `judge_blob`,
  `judge_keys` and `judge_append` classify every answer and every client
  error with no catch-all. `key_for` picks the one document whose hash is
  the committed record's. A `Trouble` is why a request has not been
  delivered yet. It is stored and shown, and never ends anything.
- Schema 8 (`sql/008_intro_sends.sql`, queries in `sql/intro_send.sql`):
  `intro_pins`, one pin for each name, in `name_record`'s row columns, and
  `intro_sends`. CHECKs say what each state may hold.
  `store.start_intro_send` is the first durable step. In one transaction it
  looks for an earlier request, compares the whole stored pin, writes the
  new pin if there is one, and stores the offer and the request with its
  ticket. Only `intro_send_parts` reads a ticket or a description, and only
  `intro_send_sealed` reads sealed bytes. `store.Redeemed` connects a
  request to its contact in the commit that consumes its offer.
- `daemon/engine`: the jobs `EarlierIntroSend`, `IntroPin`,
  `StartIntroSend`, `IntroSends`, `SweepIntroSends`, `OpenIntroSends`,
  `IntroSendStep`, `SealIntroSend`, `BeginIntroAppend`,
  `ReserveIntroProof`, `MaySendIntro`, `DeliverIntroSend` and
  `NoteIntroTrouble`. The notice `IntroSending` nudges the sender.
- `daemon/intro_sender` (`weft/actor`, as the redeemer): at most
  `max_attempts` (4) runs, each with a deadline. Its module doc has the
  steps of an attempt. The first append of an attempt has no new proof, so a
  lost acceptance, a full queue and a refused deadline all cost no work.
- `daemon/postage`: the only module of the daemon that names a postage
  method. Its types are opaque, and the module doc says where L402 and MPP
  would be added. `daemon/solver` (`weft/actor`) does all the hashing in
  pieces of `postage.piece_tries`, one at a time, first come, first served.
  Any number of proofs uses one scheduler, and callers take turns. On an
  M4 Max that was also running other work (3.4 million hashes a second),
  22 bits take 1.2 s on average and 28 bits 78 s (both worked out from that
  rate). A piece takes 41 ms.
- `daemon/lookups` (`weft/actor`): at most `max_lookups` (4) lookups at
  once. It monitors each holder, and the lookup runs in its caller's
  process. It is started before the engine, so a worker's restart does not
  reset the count.
- `daemon/api`: `intro_request(ask, evidence, accept_change)`, which returns
  as soon as the request is committed, `intro_sent(skip, max)` and
  `name_live(names)`. `Evidence` is `LookUp(policy)` or
  `SuppliedChain(chain)`, so the two cannot be combined.
- Local API: `intro_request` and `intro_sent`, operator scope. A change that
  needs approval is the error category `approval_needed`, with a `change`
  object. `intro_request` and `name_show` run in a process that is cancelled
  if the client goes away. A client must not half-close its side.
- CLI: `intro request` and `intro sent`. A change that needs approval exits
  7, and nothing else does. The settings `--exit-streams`,
  `--dns-resolvers` and `--web-roots` of `init` and `daemon` are saved in
  `config.json` as `exit_streams`, `dns_resolvers` and `web_roots`. A bare
  `pondline daemon` uses its own options for that run and does not save
  them, as for `--carrier`. A file without the settings loads, and writing
  the file again keeps the ones that are not given.

Invariants, with their tests (`D` is `test/daemon/intro_send_test.gleam`, `T`
is `intro_start_test`, `S` is `intro_sender_test`, `Q` is
`intro_request_test`, `U` is `intro_surface_test`, `P` is `postage_test`, and
`M` is the property test in `intro_send_model_test`):

- The pin, the offer, the ticket and the request are one commit, and a
  repeat never makes another (T,
  `a_lost_commit_leaves_all_of_a_request_or_none_test`,
  `a_pin_is_never_kept_without_its_request_test`; M). Requests that
  race from one pin keep exactly one (T,
  `concurrent_changes_of_one_pin_keep_exactly_one_test`,
  `a_pin_that_moved_away_and_back_is_another_pin_test`,
  `only_one_of_two_decisions_by_one_pin_is_kept_test`). A pin that moved is
  decided again (Q, `a_pin_replaced_during_a_lookup_is_decided_again_test`,
  `a_pin_replaced_before_the_commit_is_decided_again_test`).
- A `ChangeId` is made only from what the operator typed, in
  `cli.accept_change` and `local_api.parse_accept_change`. A lookup cannot
  approve itself (Q, `a_lookup_cannot_approve_its_own_change_test`), and an
  identifier that is not needed sends nothing (Q,
  `an_identifier_that_is_not_needed_sends_nothing_test`).
- The sealed bytes are stored once, before any append, and only they are
  sent (S, `a_sealed_request_is_never_sealed_again_test`,
  `every_engine_failure_is_resumed_after_a_restart_test`,
  `every_network_failure_is_resumed_after_a_restart_test`; M checks it at
  every append). They are sealed only to the committed record's key, and no
  answer changes the pin (S, `nothing_is_sealed_to_another_key_test`).
- The invitation, the sealed deadline and the request share one deadline,
  `limits.intro_request_seconds` after the commit (S,
  `the_three_deadlines_agree_test`). The only other retention that is
  offered is an hour shorter. Anything shorter could be stored by a mailbox
  and dropped by the named daemon (D,
  `what_the_mailbox_stores_the_named_daemon_accepts_test`; Q,
  `a_fast_requester_is_delivered_or_told_test`).
- Every append has a permit (`engine.begin_intro_append`), and none is given
  at or after the deadline (S, `nothing_is_sent_at_the_deadline_test` and
  the deadline tests around it). Only a matching receipt, the `Hello` or the
  deadline ends a request (S, `no_refusal_ends_a_request_test`,
  `a_receipt_for_something_else_delivers_nothing_test`).
- A proof is made only after `BadAdmission`. An attempt makes at most one,
  and a request at most `limits.max_intro_proofs`, counted durably before
  each (S, `endless_bad_admissions_cost_a_bounded_number_of_proofs_test`,
  `a_full_queue_costs_no_proof_test`,
  `an_offer_that_cannot_be_used_costs_nothing_test`; P).
- The web origin is contacted only with that request's permission, and a
  supplied chain makes no lookup (Q,
  `the_web_origin_vouches_only_with_permission_test`,
  `a_supplied_chain_leads_to_a_contact_without_a_lookup_test`). Lookups are
  bounded and end with their callers and clients (Q,
  `lookups_are_bounded_and_die_with_their_callers_test`; U,
  `a_client_that_leaves_closes_the_lookups_stream_test`).
- The contact is called what the operator typed as the name, with part of
  this daemon's identifier after it if something has that name. The `Hello`
  carries no description, and nothing of the named party's becomes a name
  (Q, the whole-path tests).
- The ticket, the description, the sealed bytes and the nonce reach no log,
  crash report or rendered value (`secrets_test`,
  `a_sent_request_reaches_no_log_and_no_rendering_test`).

Known gaps:

- A request cannot be cancelled. Once its first append begins, nobody can
  say whether it was delivered. If the mailboxes can be reached, that is
  seconds after the commit. Every request ends within 23 hours by the
  daemon's clock. To send another one sooner, use a new idempotency key.
- A request that was refused every time still ends as `unconfirmed` once its
  first append has begun. Its last trouble says what happened.
- If the requester's own mailbox refuses to create the queue, the request
  stays `preparing` with no trouble until it expires.
- If the clock jumps forward, requests end early, and for good. A request
  made while the clock was ahead lives longer once the clock is put right.
  DNSSEC signatures and TLS certificates limit how far ahead the clock can
  have been, because neither verifies outside its dates.
- A keyed request keeps a SHA-256 of its arguments for a week, so someone
  with the database can test a guess of its description.
- `secure_delete` is off, as for the rest of the database. Erased tickets,
  descriptions and sealed bytes can stay in its free pages and its WAL.
- No live test sends a request over Tor. `resolver_network_test` covers a
  live lookup, and the onion calls are the ones every other worker makes.

## Simulation seams

Nil-by-default hooks a deterministic simulation (`docs/dst/plan.md`) uses to
run the real tree. `config.new` sets every one to production, and no `src`
module builds anything else: a `timer.Injected`, a fault hook, a dialer
override, a database override or an interceptor is constructed only under
`test/`. `test/daemon/seams_test.gleam` runs an exchange with every seam
written out at its default and checks each set seam reaches its boundary.

- **Timers** (`Config.timer`, default `timer.WallClock`): threaded by
  `node.launch` into `scheduler` and `fetch_manager`
  (`actor.with_timer_source`), `fetcher`, `provisioner` and `carrier`
  (`sm.with_timer_source`), and into every weft run deadline:
  `scheduler.send_batch`, `fetcher.start_run`, the carrier's bootstrap
  `run` and the pairing registry's run and cleanup deadlines
  (`weft.with_timer_source`, from the sibling weft checkout).
  `carrier.start_with_bootstrap` (tests only) stays on the wall clock.
- **Poll clock** (`Config.poll_clock`, default `poll.monotonic()`): kept in
  `api.Daemon`; `api.await_file` (invite), `node.wait_for_lock` (stop),
  the rendezvous open and claim, and every wait of a pairing run (the
  `pairing.Link` clock) use `poll.until_on`. The registry measures a kept
  outcome's age on the same clock's `now`.
- **Network** (`Config.dialer`, default `None` = `carrier.dialer`), and for
  name lookups `Config.adjust_resolver` (default `None`), which may replace
  any part of the resolver but its choice about exit streams.
- **Database** (`Config.database`, default `None` = `daemon.db` in the state
  directory, created `0600`). An override, such as a shared-cache in-memory
  URI, is opened as given; `lock.db` stays a file.
- **Store faults** (`Config.store_faults`, `store.open_with`): consulted once
  per `store.transaction` after the migrations. `Down` fails before
  `BEGIN`, `AckLost` commits and then fails; both return an `Ioerr`.
- **Engine faults** (`Config.engine_faults: Option(fn(JobKind) -> JobFate)`):
  every engine job carries a `JobKind`; `handle` asks the hook and `run`
  applies the fate: `FailBeforeApply` answers `Unavailable` unrun,
  `ApplyThenFail` runs the job (commit and notices) and answers
  `Unavailable`.
- **Mail interception** (`Config.interceptor`): every cross-actor `tell` and
  `ask` (`engine`, `status`, `events`, `scheduler`, `provisioner`,
  `fetch_manager`, `pairing`, `carrier.GetTor`) goes through a
  `mail.Handle`. Without an
  interceptor it is a direct send, no extra hop. With one, the send becomes a
  `Parcel(from, to, label, deliver)` handed to the runner; `from` and `to` are
  roles (`fetcher/<queue hex>` per fetcher), `label` a fixed word (the
  engine's `kind_label`). Not intercepted: ask replies, self-sends, weft
  timers and run outcomes, the event registry's fan-out to subscribers, Tor
  port events, exits and monitors, and the network (the dialer's seam).
- **Randomness**: every id and capability draw in the runtime goes through
  `config.suite`; `credential` (the local API front door) uses
  `primitives.random_bytes` and is outside the simulated tree.

## Local API and CLI

The daemon's front door (spec §9): a Unix socket for an agent adapter and
the operator, and the `pondline` command that speaks to it.

- `daemon/credential`: two scopes, `Operator` and `Agent`. At start,
  `ensure` creates `operator.cred` and `agent.cred` in the 0700 state dir
  (32 random bytes, exclusive create, mode 0600) and reads them back on a
  restart. `authenticate` compares in constant time and runs both
  comparisons; `permits` is the scope order. The agent file is what an
  operator copies into an agent's sandbox.
- `daemon/local_api_protocol`: the wire format, shared by server and client.
  Newline-delimited JSON, `{"v":1,"credential":b64,"op":...,"args":{...}}`
  answered by `{"ok":true,"result":...}` or `{"ok":false,"error":{"category",
  "message"}}`. Categories: `unauthorized`, `forbidden`, `not_found`,
  `invalid`, `refused`, `unavailable`, `too_large`. Bounds: `max_line_bytes`
  (256 KiB), `max_receive`, `max_wait_ms`.
- `daemon/local_api`: the server over `<state_dir>/api.sock` (mode 0600).
  One process per connection; one wake hub (`weft/actor`) holds the single
  runtime subscription and wakes waiting `receive` calls. A waiting `receive`
  is `weft/poll` on a clock whose rest is a wait on the hub's wake. The
  acceptor (blocked in `accept`) and the connection processes (an idle read
  timeout on the socket) stay plain `spawn_unlinked`: neither is a task with a
  deadline over its total time. It serves a `Backend` record
  (`daemon/local_api_types`), never the runtime directly. Spoken codes
  (ADR-016) add `Backend.invite_code`, `await_code` and `accept_code` and
  the types `CodeInvite(run, code, expires_at)` and `PairingOutcome`
  (`Paired(contact)`, `NeverClaimed`, `Stalled`, `ConfirmationFailed`).
  On the wire: `invite` with `"code": true` (with `"ticket"` true as well
  it is `invalid`) answers `{"run": hex, "code": text, "expires_at":
  unix seconds}` and nothing of the invitation; `await_code` takes
  `{"run": hex}` and holds the connection until the run ends, up to
  `api.code_wait_ms`; `accept` takes `"code"` (text) and an optional
  `"rendezvous"` (`HOST:PORT`, refused without a code) in place of
  `"invitation"` or `"ticket"`, exactly one of the three. `await_code` and
  a code `accept` answer `{"outcome": "paired" | "never_claimed" |
  "stalled" | "confirmation_failed", "contact": hex | null}`, the contact
  set only when a joiner paired. The run belongs to the registry, so a
  client that goes away between `invite` and `await_code` strands
  nothing.
- `daemon/local_api_backend`: the only module that maps the runtime's
  `daemon/api` onto `Backend` (`from_daemon`), and `start_node`, which turns
  the CLI's options into a runtime `Config` (`127.0.0.1:PORT` is a loopback
  mailbox, anything else must be an onion) and starts the node. Reconcile
  runtime API changes here.
- `daemon/local_api_client`: one request over the socket; used by the CLI
  and the tests.
- `daemon/cli` (pure parse, `Environment` default `~/.pondline` / `PONDLINE_STATE_DIR`, `ContactRef` petname/prefix resolution, request building, exit codes), `cli_render` (human output; `messages` is the `audit` operation reshaped client-side into an inbox grouped by contact, titled by the names `contacts` lists, with payloads decoded unless `--no-decode`; control characters in peer text are escaped), `json_indent` (re-indents `--json` output only when standard output is a terminal, applied in `pondline.gleam`), `cli_run` (`init` and persisted `<state-dir>/config.json` + `provision.cap`, `plg1` grant token materialization, runtime effects; ADR-015), and the top-level `pondline` module (`gleam run -m pondline -- <command>`). Release launchers export `PONDLINE_TOR_BIN` and `start_node` resolves `pondline-tor` automatically or fails fast under `--carrier tor`. `invite accept` takes an optional `--budget N` (`api.accept_with_budget`).
  Spoken codes (ADR-016): `invite create --description TEXT --budget N
  [--auto-approve] --code`, with `--code` alone (beside `--out` or
  `--ticket` it is a usage error), and `invite accept --code [--file FILE
  | --stdin] [--rendezvous HOST:PORT] [--description TEXT] [--budget N]`,
  where neither source means a prompt (`Input.InputPrompt`), `--rendezvous`
  is checked as `HOST:PORT` and goes only with `--code`, and `--ticket`
  with `--code` is a usage error (`InviteOutput.SpokenCode`,
  `AcceptForm.FromCode(rendezvous)`). `cli_run.run_with(command,
  announce)` is `run` with the function that writes what must appear
  before the command ends: `hand_out_code` prints the code alone on
  standard output (with `waiting for the joiner to enter the code` on
  standard error) the moment the daemon answers, then sends
  `cli.await_code_request(run)` and reports the outcome; in JSON mode the
  first answer is printed as a response line and the outcome's as the
  second. A prompt writes `pairing code: ` to standard error and reads one
  line. `prepare_input` trims a code and refuses one that does not decode,
  locally and with exit 5, before the daemon is asked. Timeouts: the
  first `invite create --code` call waits `cli.invitation_timeout_ms`
  (670 s), the wait for the run `cli.code_wait_timeout_ms` (710 s), and a
  code accept `cli.code_accept_timeout_ms` (1120 s: a bootstrap, the claim
  retried as a ticket's call, the claimed slot's run with one call and the
  close, and the ticket's redemption); `cli_test` checks both bounds. Only
  `paired` exits 0; `never_claimed`, `stalled` and `confirmation_failed`
  exit 5 with a message naming the operator's next step, different for
  the inviter and the joiner.
- `daemon/build`: the running build's identity (`Identity(version,
  commit)`), read from `PONDLINE_BUILD_VERSION` and `PONDLINE_BUILD_COMMIT`,
  which the release launcher exports (`scripts/release.sh`, ADR-003
  addendum); a build run from source reports `dev` and `unknown`. It is
  printed by `pondline --version` and is the `version` and `commit` fields
  of `health` (added in `local_api_backend`, so a test backend has none).
- `daemon/internal/ffi_local_socket` and `ffi_local_system` over
  `src/daemon_local_ffi.erl`: Unix sockets, the monotonic clock, private
  files and directories, raw fd-1 stdout and stdin, executable lookup, and the environment.
  `read_stdin_line(max)` (`file:read_line` on `/dev/stdin`, raw) is the
  code prompt's one line when standard input is not a terminal, newline
  included, empty at end of input and `too_large` past `max`; the prompt
  passes `limits.max_pairing_code_bytes * 4`. It exists because
  `gleam_stdlib` and `gleam_erlang` read nothing from standard input, and
  `read_stdin` reads to end of input, which a prompt cannot wait for. On a
  terminal the prompt uses `read_hidden_line(max)` instead, chosen by the
  pure `cli_run.echo_policy` (`HideEcho` only for `InputPrompt` on
  `StdinTerminal`; `--stdin` and `--file` never touch the terminal). It
  starts OTP's raw terminal mode (`shell:start_interactive({noshell,
  raw})`), reads keys through the io server, applies backspace and Ctrl-U
  itself, and restores cooked mode in an `after`; the VM also resets the
  terminal when it dies. OTP's `{echo, false}` does nothing under
  `-noshell`, and raw mode needs standard output to be a terminal too, so
  with standard output redirected the command refuses with "cannot hide
  the typed code here; use --stdin or --file" before it prints the prompt,
  rather than read with echo on. A newline goes to standard error after
  the hidden read. `stdin_is_terminal` asks `prim_tty:isatty`, as
  `stdout_is_terminal` does.

Invariants:

- Order of checks in `handle`: parse, version, credential, operation, scope,
  arguments, backend. A forbidden operation never has its arguments read and
  never reaches the backend.
- The agent scope may do contacts, send, receive, acknowledge, status and
  health only. Invite, await_code, accept, approve, decline, close,
  raise_budget, rename, audit and incidents are operator-only, and so is
  every `name_` and `intro_` operation ("Published names" and "Requests
  to published names" above)
  (`required_scope`). `rename` (CLI `contact alias`) rewrites
  `relationships.description`, the name petnames resolve against, and
  refuses an empty name, one over `max_description_bytes` or one with a
  control character.
- `send` takes an optional `idempotency_key` (CLI `--idempotency-key`),
  sent only when given; `incidents` (CLI `pondline incidents [--limit N]`)
  lists identifiers, counts and times and never a payload.
- A credential is a `Secret`, appears in no log or error text, and never in
  argv: the CLI reads it from `--credential-file`, `PONDLINE_CREDENTIAL_FILE`
  or `<state-dir>/operator.cred`. A payload comes from `--file` or `--stdin`
  only. No option named for either exists, which `cli_test` checks for every
  command. A spoken code is the same: it comes from `--file`, `--stdin` or
  the prompt, `--code` is a flag, and a code typed after it or anywhere
  else is a stray word refused without repeating it or any of its words
  (`cli_test.no_command_accepts_a_code_in_argv_test`); a mistyped code's
  refusal names the word's position and never the word
  (`cli_run_test.a_mistyped_code_is_refused_locally_test`).
- Line framing is `recv_line` in the shim, not `{packet, line}`, because the
  built-in mode truncates a long line instead of refusing it. A line over
  `max_line_bytes` gets `too_large` and the connection closes.
- `receive` registers with the hub before its first read, so a wake between
  the read and the wait is not lost. One response is capped near 128 KiB of
  payload; the rest stays for the next call.
- `invite create` writes the invitation to its `--out` file (0600, refuses
  to overwrite, checked before the daemon is asked) and prints only the path.
  With `--ticket` it prints the ticket alone on standard output (and the
  path, if `--out` was also given, on standard error). `invite accept
  --ticket` reads the ticket from `--file` or `--stdin`. `--ticket` is a
  flag, and a stray word is refused without being repeated, so a ticket
  never reaches argv or an error; `cli_test` checks every command. The
  local API's `invite` takes `"ticket": true`; `accept` takes exactly one
  of `invitation`, `ticket` and `code` (ADR-016). `api.invite` and onion `api.accept_ticket` wait up to `api.bootstrap_wait_ms` (180 s) while Tor is `TorStarting`, `carrier` nudges `provisioner`, `scheduler`, and `fetch_manager` when bootstrap completes, and `pondline service install|uninstall|status` (`daemon/service`) manages per-user `launchd` and `systemd --user` daemon units. The CLI waits `cli.invitation_timeout_ms` (670 s) for
  `invite create` and a ticket accept, at least the daemon's own bound
  (`cli_test`), and refuses a ticket input that is not text locally. An
  unknown `--name=value` is named without its value.
- Exit codes: 0 ok, 1 local failure, 2 usage, 3 unauthorized or forbidden,
  4 not found, 5 refused, invalid or too large, 6 unavailable, 7 a changed
  record needs approval and nothing was sent.
- The spoken-code surface is tested at each layer:
  `local_api_test.invite_await_and_accept_carry_a_spoken_code_test`,
  `every_code_outcome_has_its_own_name_test` and
  `a_code_is_one_source_and_its_refusals_do_not_repeat_it_test`;
  `cli_test.invite_create_with_a_code_test` and
  `invite_accept_with_a_code_test`;
  `cli_run_test.invite_create_with_a_code_prints_it_then_waits_test`,
  `invite_accept_with_a_code_trims_and_sends_it_test` and
  `every_code_outcome_is_told_apart_test`.
- Known gaps: a connection process that crashes leaves its socket open until the
  acceptor exits; a Unix socket path is limited to about 100 bytes, so a
  long state dir fails at `listen`. The code prompt hides the terminal's echo
  (raw mode, above). The decision is tested (`prompt_echo_test`); the raw
  read is not, since it needs a pseudo-terminal, and is checked by hand by
  driving `pondline invite accept --code` under python's `pty` and
  confirming the typed text is absent from the captured output. Ctrl-C at
  the prompt still raises the VM's break menu, as it always has.

## Deep Docs

- `docs/spec.md` §6.1 (transport), §6.2, §13.1 (no silent downgrade).
- `docs/adr/010-dedup-and-quarantine.md` (repeated identifiers, quarantine,
  incidents) and `docs/adr/011-idempotent-accept-and-send.md` (idempotency
  keys).
- `docs/adr/017-named-intro-endpoints.md` (published names; its addendum of
  2026-11-29 has the named daemon's states and rulings) and
  `docs/crypto-profile-v1.md` §13 (the seal).
- `docs/adr/016-spoken-pairing-codes.md` (pairing by spoken code, with its
  addenda; the 2026-11-28 one is the guess reservation),
  `docs/spec.md` §4.3, §4.4 and §9.2, and
  `packages/core/src/core/rendezvous.gleam` (the steps the drivers run).
- `packages/core/src/core/http1.gleam` (framing and bounds) and
  `core/mailbox/codec.gleam` (the body).
