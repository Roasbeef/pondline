# sim

## Purpose

The deterministic simulation test (DST) of the real shell: two daemon trees
and one mailbox tree, production code throughout, running in one VM against
a simulated network, clock, timer wheel and store faults driven by a seed
(`docs/dst/plan.md`; method: the `/dst` skill). A test harness that compiles
as a library, so its campaign entry points run with `gleam run -m`. It is
registered in `lint/policy.harness_packages()` (panics and `let assert`
allowed in `src/`, each assert still named) and no production package
depends on it, so its fake crypto can never reach a release (spec §13.3).

## What is real and what is simulated

| Component | Real | Simulated |
| --- | --- | --- |
| Daemon trees (`daemon/node`: engine, store, scheduler, fetchers, fetch manager, provisioner, carrier, status, events, lock, the pairing registry) | all of it, started with `node.start` | nothing |
| Mailbox tree (`mailbox/node`: coordinator, notifier, sweeper, `service`, the long poll, the rendezvous slots) | all of it | the nameplate draw's randomness, from the seed through `node.Config.random` |
| Operator and agent | `daemon/api` calls from op processes, spoken codes included (`invite_code`, `await_code`, `accept_code`) | which calls, from the seed; how a code was heard |
| A stranger on a nameplate (ADR-016) | `daemon/pairing.run_joiner` and `mailbox_client` over a dialer of its own (node `s`) | its capabilities and guessed words, from the seed |
| HTTP | the client's framing (`mailbox_client`, `core/http1`) and the mailbox codec | mist; `sim/net` frames the server side as `mailbox/http` does |
| Network | `transport.Dialer` seam | `world.dialer`: requests and responses park with the runner |
| Stores | SQLite with full strictness | shared-cache in-memory databases kept alive by a keeper connection |
| Clocks and timers | weft's `Injected` timer source, `weft/poll` | one virtual clock in `atomics`, a timer wheel in the runner |
| Randomness and crypto | SHA-256, SHA-512, HMAC, ChaCha20-Poly1305, X25519, Ed25519, the whole CPaceOQUAKE run and Kemeleon | `sim/suite`: entropy from seed and counter; fake ML-KEM (keys that pass FIPS 203's modulus check, so Kemeleon round-trips them) and ML-DSA at real sizes |
| Cross-actor mail | `daemon/mail`, `mailbox/mail` handles | interceptors park every parcel |

## Key Types

- `sim/seed`: `Script(mode, enabled, ops)` decoded from bytes: byte 0 mode
  (`% 4`: approval × budget), bytes 1–2 a little-endian fault mask over
  `FaultClass` (`StoreDaemon`, `StoreMailbox`, `Engine`, `NetLoss`,
  `NetDelay`, `MailboxDown`, `Byzantine`, `Skew`, `Peer`, `Limits`,
  `Restarts`, `Kills`, `Restore`), then two-byte ops (`op % 26`, argument).
  A masked op is an honest send or a short advance. `mask_off` clears
  classes. New ops only ever go on the end of the table: `op_count` went
  from 20 to 21 for `RestoreMailbox` (every corpus op byte then below 20)
  and from 21 to 26 for spoken codes (every corpus op byte then below 21),
  so the corpus kept its meaning each time, while a swarm seed drawn from
  the same generator seed decodes differently. The spoken-code ops
  (ADR-016) are 21 `CodeInvite(party)`, 22 `CodeAccept(party, pick,
  Exact)`, 23 `CodeAccept(party, pick, Misheard(word))`, 24
  `Stranger(pick, intent)` (`Guesses` runs the joiner's half with guessed
  words, `WalksAway` leaves the slot claimed and silent) and 25, the
  `Engine` class's fault on the two rendezvous jobs (`RendezvousFailures`,
  `ReserveRendezvousGuess`), which has its own op because `job_kinds` is
  indexed by the argument and adding them there would have moved every
  corpus seed's engine fault. Only op 25 is gated: a code op is an
  operator's or a stranger's, not a fault.
- `sim/code_ledger` (ADR-016): what the runner knows about every code
  run, keyed by its slot identifier, and the checks that read the wire.
  The runner feeds it at dispatch (`dispatched`, with a `Start`: the cap,
  whether a joiner's slot was `Waiting`, the faults so far and standing),
  as requests are written (`written`), as the mailbox answers before any
  lie (`served`), and as an answer reaches a live reader intact
  (`delivered`). It keeps the pool of codes (`issued`, `take`, `recent`)
  the way the runner keeps invitation files, marks the points of a run the
  counting rule turns on (the inviter handed `m3`, its `m4`, its close; the
  joiner's `m3`, the `m4` it opens), and gives the oracle `runs`,
  `pairings`, `owed` and `released`.
- `sim/restore`: the `Restore` class. `install` adds a `sim_backup` table
  and a trigger to the mailbox's database before the node starts, so
  every envelope the mailbox inserts is copied inside its own
  transaction; `restore` (the `RestoreMailbox` op, at an op boundary on
  the keeper) puts back every backed-up envelope that has a tombstone, at
  its old `seq`, deletes the tombstone and counts its bytes again. The
  runner drops the restored pairs from its tombstone history, so
  `never_resurrected` does not blame the mailbox for the harness's
  restore.
- `sim/world`: `World` (inbox, `Cells`, fault `Table`), the `Inbound` message
  every seam reports with (`Issued(op, run, code)` is a `CodeInvite`'s
  code, sent while the op waits for its run), the `Outcome` an op ends
  with (`Coded(CodeEnding)` for a code run), and one builder per seam.
- `sim/runner`: `run(seed, Options) -> Report` (violations, excuses, the
  snapshot, steps, virtual time).
- `sim/oracle`: `View`, `Facts`, `safety`, `liveness`, `Violation`, `Excuse`.
- `sim`: `double_run`, `corpus`, `regressions`.
- `sim/swarm`, `sim/replay`: the campaign and replay entry points.

## Relationships

Depends on `core`, `primitives`, `daemon`, `mailbox`, `weft`,
`gleam_erlang`, `gleam_otp`, `sqlight`, `simplifile`, `argv`, `qcheck`.
Nothing depends on it. FFI is confined to `sim/internal/ffi_vm` over
`src/sim_ffi.erl` (quiescence, atomics, ETS, the supervisor's children, the
stderr sink, the logger level, a term digest).

## Traffic

The runner is the event loop. It releases one parked event (a parcel, a due
timer, a request, a response), waits until the VM is quiescent, drains the
reports the release caused, runs the safety oracle if a transaction began,
and picks the next event: the ready set sorted by a key independent of BEAM
scheduling, then indexed by the seeded generator. Time jumps to the earliest
timer only when nothing is ready. Ask replies, self-sends, weft-internal
wakes and run outcomes, the event fan-out, the notifier's wake-ups and
supervisor traffic are not parked; each is caused by one release and settles
inside its step.

## Invariants

- **Exact replay.** Every corpus and regression seed runs twice and the
  snapshots (event trace, op outcomes, log lines, a digest of every row of
  the nine daemon and six mailbox tables `runner.snapshot` lists, which
  include `rendezvous_failures`, `rendezvous` and `rendezvous_messages`
  and leave out `fingerprints`, `incidents`, `attempts`, `send_keys` and
  `blobs`) must be identical (`test/sim/corpus_test.gleam`);
  `sim/swarm --double` does the same over a campaign.
- **Quiescence is confirmed over every process.**
  `erlang:statistics(total_active_tasks_all)` does not count a process
  inside a dirty NIF (every SQLite call is one), and it is summed over the
  run queues without a lock, so it can miss a process moving between
  schedulers. `ffi_vm.quiesce` treats it as a hint and then reads every
  process's status and reductions twice, passing only when every process
  was `waiting` in both passes and the passes are identical. Reading the
  registered processes alone missed dirty NIFs in about one seed in ten
  before it was added. Later, on a loaded CI runner, it missed the
  unregistered op process of `api.invite_code` between `BlobStored` and its
  `OpenRendezvous`, so time jumped and the honest spoken-code seed
  diverged. The two passes cost about 1.5 ms a step.
- **Keys are content, not arrival order.** Parcels are keyed by sender role
  (`op<n>`, `req<n>`, `forge<n>`, `net:<its first request>` for a run's
  task, or the seam's label), target, label and a sequence per that stem;
  requests by node and content; timers by deadline and the arming role;
  request ids are assigned at release. Two parcels with one stem from two
  processes are the same message to the same target, so their numbering
  cannot change a run.
- **One sender's parcels in program order.** Only the head of each sender's
  queue is ready.
- **The heal phase only stops misbehaving.** It clears armed faults, brings
  the mailbox up, zeroes skews, stops holding the network, and lets time run
  in five-second rounds (liveness checked every thirty) for at most fifteen
  virtual minutes. It never restarts, reconnects or resets anything.
- **Excuses are exact and counted** (the swarm prints a census):
  `lied_append` (a failed row whose `Append` response was a lie) and
  `corrupted_fetch` (a message, receipt or handshake whose envelope reached
  its reader in a lied-about fetch response, which the reader dropped and
  acknowledged), and `code_run_faulted` (a spoken-code run held to an
  ending that did not reach it while a fault was armed, fired or standing,
  the excuse naming them: ADR-016's run is lost with its daemon by design).
  `sim/oracle`'s module doc is the reference. Removed as
  fixed: `h4_retried_send` and `h4_retried_accept` (ADR-011; the ops send
  each payload tag as its idempotency key with `api.send_with_key`, and an
  accept is keyed by its invitation) and `closed_queue_unacked` (the
  fetcher acknowledges before it checks liveness, and the fetch manager
  drains retired queues a restart left owing).
- **Spoken codes are checked on the wire and in the store.** At write and
  answer time (`sim/code_ledger`): `code_cap`, `one_body_per_index` (so
  `m4` is released at most once), `m4_gated` and `first_claim_stands`. In
  the store, after every write: `code_contact` and `guess_bound`. After the
  heal: `code_paired` and `code_misheard` (liveness), and the three
  counting checks, `failure_counted` (at least `min(cap, owed)` rows),
  `honest_uncounted` (in a seed no fault touched, no more rows than owed)
  and `failures_kept` (rows lost inside the window at most the releases
  the wire shows). The counting rule is the daemon's reserve-then-release
  (`sim/code_ledger`'s module doc).
- **Kill budget.** At most two kills per daemon incarnation and two on the
  mailbox, so the supervisors' wall-clock restart intensity never decides a
  run.

## Entry points

```sh
gleam test                                          # corpus + regressions, each twice
gleam run -m sim/swarm -- --seed 1 --runs 1000      # stop at the first failure
gleam run -m sim/swarm -- --seed 1 --runs 1000 --keep-going --without skew,peer
gleam run -m sim/swarm -- --seed 1 --runs 200 --double   # determinism campaign
gleam run -m sim/replay -- <seed hex>               # every event and log line
```

`--from N` starts at run index N of the generator, so a campaign shards over
several VMs (`erl ... -eval "'sim@@main':run('sim@swarm')" -extra ...`). Long
campaigns need `+t` raised: each daemon start makes atoms for its names.

## Regressions

`sim.regressions()` holds the seeds of production bugs the swarm found and
that are not fixed yet; the test asserts each still fails its check. It is
empty. When a fix lands, move its seed to the corpus, where it must pass.
Fixed so far:

- H1 (ADR-008): a daemon clock five seconds ahead of the mailbox; the
  default deadline (`now + retention`) was refused `BadDeadline`, which the
  scheduler treated as permanent (`outbox_settled`). The sender's slack
  below the mailbox's maximum and the retried, shortened offers fixed it;
  the seed is the corpus entry commented "H1".
- H2 (ADR-010): a byzantine peer repeats a message id; the receiver's commit
  failed on `UNIQUE (contact, message_id)`, the envelope was never
  acknowledged and every later one on that queue waited behind it
  (`queues_drained`). The core now ignores the repeat and records an
  incident; the seed is the corpus entry commented "H2".
- The P model's counterexample (ADR-010, addendum): a mailbox restored from
  a backup serves envelopes the receiver already acknowledged. The engine
  answered each `Repeat` and the fetcher never named it again, so the
  fetcher spun on it (the runner's livelock check) and the mailbox held it
  (`queues_drained`). Found by the P model first; the `restore` class was
  added to make the swarm see it, and it finds it blind on the pre-fix
  code. A repeat now marks its row unacknowledged; the seed is the
  corpus entry commented "The P model's counterexample".
- Two ADR-016 counting findings, made against the code before the
  reserve-then-release rule, which fixed both; the seeds are the corpus's
  last two entries. A misheard code's failed confirmation went uncounted
  when the engine failed the record before applying it
  (`00040015000850190617010850085008c0`, `failure_counted`); and two codes
  open at once at two failures, each passing the count before either
  recorded, left A holding four guesses inside the window
  (`000000150008501701085008501500085017010850085015000850150008501800085018010850085008c0`,
  `guess_bound`).

## Spoken-code mutants

Each new check was shown to catch a one-line mutant of production code on
a corpus seed, then the mutant was reverted (the change's report has the
commands):

- `core/pairing_code.password` ignores the words: the misheard seed
  pairs, `m4_gated`, `code_contact` (both sides) and `code_misheard`.
- `core/rendezvous.inviter_release` skips the `confirm_J` check: the
  misheard seed, `m4_gated` and `code_misheard`.
- `mailbox/service.claim_rendezvous` binds a second claim on a claimed
  slot: the walks-away seed, `first_claim_stands`.
- `daemon/api.check_failures` refuses only past the cap: the cap seed,
  `code_cap` three times.
- `daemon/pairing.linger` re-runs the inviter's steps: the honest
  operator-approval seed, `one_body_per_index`.
- `daemon/pairing.joiner_steps` releases its reservation before sending
  `m3`: the misheard seed, `failure_counted` and `failures_kept`.
- the inviter never releases on a match: the honest seed,
  `honest_uncounted`.
- `daemon/store.reserve_rendezvous_guess` admits a guess at the cap: the
  two-codes-at-once seed, `guess_bound`.
- the same function prunes every row: two misheard runs,
  `failure_counted` and `failures_kept`.

## Known gaps

- Not driven: the Tor carrier (`tor: None`; the dialer is overridden), the
  local API socket and CLI, mist, `node.stop`'s lock wait (the runner kills
  the supervisor itself), the sweeper's expiry of envelopes (virtual time
  never reaches retention).
- Pairing by ticket (ADR-009) is driven only as a spoken code's hand-off:
  `invite_code` stores the blob and `accept_code` fetches it. No op pairs
  by `invite create --ticket` alone.
- Spoken codes (ADR-016): the runner hands a code across only to the other
  daemon's own mailbox (no `--rendezvous`); a byzantine mailbox can
  corrupt, truncate or replace one answer but cannot serve two different
  bodies at one index, so the drivers' first-message rule is exercised
  only through `one_body_per_index` catching a side that steps again; the
  failure rows carry no run, so the counting checks are by count per
  daemon; and an inviter handed `m3` is owed a row from the wire only when
  no fault touched its op, because a reservation the engine failed looks
  on the wire like a judged guess (an op that reports `confirmation
  failed` is owed a row whatever the faults).
- A store fault is armed per node and fires on the next transactions, so
  which job it hits depends on the schedule, not on its kind.
- The swarm draws op arguments uniformly; ops that need an earlier op's
  result (an accept needs an invitation) fall back to a short wait.
- Measured, in `docs/architecture/sim.md` with the recall, mutation and
  coverage numbers: end-to-end retransmit and quarantine are never called in
  500 swarm seeds, a refusal of an input exactly at a limit passes, and
  `sim/swarm` exits 0 whatever it finds, so read its census.
