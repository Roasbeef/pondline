# Shell DST Architecture

`packages/sim` is the deterministic simulation test of the real shell: two
`daemon/node` trees and one `mailbox/node` tree run in one VM, against a
simulated network, clock, timer wheel and store faults that a seed drives.
This document describes who owns which state, how an event moves through
the runner, how a seed becomes a run, and what the oracle checks. It also
holds the measurements that judge the harness: blind recall, mutation score
and coverage. Those measurements were made at `632db2f`. The text also
covers what was added since for requests to published names (ADR-017).

The plan and its rulings are in [`docs/dst/plan.md`](../dst/plan.md), the
evidence for the plan is
[`docs/review/2026-11-01-dst-audit.md`](../review/2026-11-01-dst-audit.md),
and the seams production exposes are in `packages/daemon/CLAUDE.md` and
`packages/mailbox/CLAUDE.md` ("Simulation seams"). The mailbox's own
processes are in [mailbox.md](mailbox.md).

## Components

The runner is the only process that decides what happens next. Every
production process runs as itself, and every boundary it has with another
process or with the outside world reports to the runner's inbox instead of
acting. The oracle reads committed tables through keeper connections, never
a process's memory.

```mermaid
flowchart TB
    subgraph Entry["Entry points"]
        swarm["sim/swarm.main<br/>--seed --runs --keep-going"]
        replay["sim/replay.main<br/>one seed, loud"]
        double["sim.double_run<br/>corpus_test"]
    end

    subgraph Run["sim/runner.run"]
        runner["runner loop<br/>pump, choose, release"]
        oracle["sim/oracle<br/>safety, liveness"]
        forge["sim/forge<br/>Forge op"]
        restore["sim/restore<br/>RestoreMailbox op"]
    end

    subgraph Seams["sim/world"]
        inbox["inbox: Subject(Inbound)"]
        cells["Cells: now, skews,<br/>transactions, mailbox down"]
        faults["Table(FaultKey, FaultArm)"]
    end

    subgraph Trees["Production trees"]
        a["daemon/node a"]
        b["daemon/node b"]
        m["mailbox/node"]
        ops["op processes<br/>sim/ops.body"]
    end

    db[("shared-cache in-memory<br/>SQLite per node")]

    swarm --> runner
    replay --> runner
    double --> runner
    ops -- "daemon/api" --> a
    ops -- "daemon/api" --> b
    a -- "Parked, Armed,<br/>Requested, Waiting" --> inbox
    b -- "Parked, Armed,<br/>Requested, Waiting" --> inbox
    m -- "Parked, Armed, Answered" --> inbox
    inbox -- "drain" --> runner
    runner -- "deliver, wake, Wire" --> Trees
    Trees -- "read clock, take fault" --> cells
    Trees -- "take fault" --> faults
    runner -- "arm fault, move clock" --> cells
    runner -- "arm fault" --> faults
    Trees --> db
    oracle -- "keeper connections" --> db
    forge -- "store.commit" --> db
    restore -- "keeper" --> db
    runner --> oracle
```

The runner's state is a single value passed through a recursive loop, so a
run has no mutable state of its own except what the seams must read without
a message: the cells and the fault table.

| Module or process | Owns | Does not own |
| --- | --- | --- |
| `sim/runner` | The event loop, the parked sets (`mail`, `timers`, `sends`, `answers`), the virtual clock's writes, the keys that order events | What any op does (`sim/ops`); what is correct (`sim/oracle`) |
| `sim/world` | The value of every seam, the `Inbound` message, `Cells` and the fault `Table` | When anything takes effect; a seam only reports |
| `sim/seed` | The seed's byte layout, `FaultClass`, `Op`, the decoder | Carrying an op out |
| `sim/ops` | The `daemon/api` calls of each operator and agent op, retries, the past-limit check | Which op runs next |
| `sim/net` | The server side of the HTTP exchange and the shape of each lie | Whether a lie or loss is armed (`sim/runner.answer`) |
| `sim/forge` | A byzantine peer's sealed message and its session commit | The receiving daemon, which processes the forgery as any envelope |
| `sim/restore` | The `sim_backup` table, its trigger, and the restore statement | Dropping the restored pairs from the tombstone history (`sim/runner`) |
| `sim/oracle` | Each named check, the excuses | Reading a process's memory; it reads `tables` rows only |
| `sim/intro_ledger` | Everything known about requests to published names, all of their checks and excuses, the coverage counts | Publishing a record, signing a chain or keeping the world's time (`sim/runner`, `sim/zone`) |
| `sim/zone` | The signed zone and its anchor, the desks' names | Verifying a chain, which is the daemon's own code |
| `sim/tables` | Read-only SQL over daemon and mailbox tables, the row digest | Any write |
| `sim/suite` | Entropy from seed, label and a shared counter; fake ML-KEM and ML-DSA at real sizes | SHA-256, HMAC, the AEAD, P-521 ECDH, X25519 and Schnorr, which are real |
| `sim/rng` | SplitMix64 as a plain value | The VM's generator, which nothing here touches |
| `sim/internal/ffi_vm` over `sim_ffi.erl` | Quiescence, atomics, ETS, the supervisor's children, the stderr sink, the logger level, the term digest | Any production module; it is reached only from `sim` |
| `sim/swarm` | Drawing seeds, the failure census, throughput | A pass or fail exit code: `main` returns `Nil`, so a campaign that found failures exits 0, and only its printed census reports them |

What is real and what is simulated is in `packages/sim/CLAUDE.md`.

## Lifecycle of a run

`runner.run` builds the world, plays every op, heals, checks liveness and
tears down. Setup installs the backup trigger before the mailbox starts, so
every envelope the mailbox ever inserts is in `sim_backup`.

```mermaid
sequenceDiagram
    autonumber
    participant S as sim/swarm or sim.double_run
    participant R as sim/runner
    participant W as sim/world
    participant M as mailbox_node.start
    participant D as daemon_node.start
    participant O as sim/oracle

    S->>R: run(bytes, Options)
    R->>R: seed.decode(bytes)
    R->>W: world.new(inbox)
    R->>R: mailbox_store.open, service.create_grant
    R->>R: restore.install(mailbox_keeper)
    R->>M: Config with clock, timer, interceptor, store_faults
    R->>D: a: config.Config with every seam, suite.new(bytes, "a")
    R->>D: b: config.Config with every seam, suite.new(bytes, "b")
    R->>R: pump(state, now)
    loop every op in script.ops
        R->>R: apply: perform, then pump to now
    end
    R->>R: heal: clear faults, skews, mailbox down, delay Prompt
    loop every heal_round_ms, at most heal_budget_ms
        R->>O: liveness every 30_000 ms, stop when it passes
    end
    R->>O: final_checks: liveness, trees_alive
    R->>R: snapshot
    R->>R: teardown: kill trees, close keepers
    R-->>S: Report(violations, excuses, snapshot, steps, virtual_ms)
```

The order matters at one place: a keeper connection stays open on each
shared-cache in-memory database for the whole run, so a database outlives a
store that a kill or a `Restart` closes, and a restarted tree resumes from
the same rows.

The run's phases have one exit that bypasses the rest.

```mermaid
stateDiagram-v2
    [*] --> Setup: run(bytes, options)
    Setup --> Ops: every tree started, or a named let assert panics
    Ops --> Ops: apply(state, index, op)
    Ops --> Heal: script.ops exhausted
    Ops --> Heal: abort sets aborted, apply skips every later op
    Heal --> Heal: heal_rounds, liveness fails, budget left
    Heal --> Final: liveness passes, or budget spent, or aborted
    Final --> Snapshot: final_checks records violations and excuses
    Snapshot --> [*]: teardown, Report
```

`abort` records a `runner` violation. It fires when the VM never becomes
quiescent, when a run releases more than `max_steps` (400,000) events
(`sim/runner.gleam:149`), or when one virtual instant holds more than
`max_steps_per_instant` (20,000) (`sim/runner.gleam:152`), which is how a
livelock is reported.

## Pipeline: one step of the event loop

`pump` is the event loop. One iteration waits for quiescence, drains what the
last release caused, runs the safety checks if a transaction began, and
releases exactly one event.

```mermaid
flowchart TB
    start(["pump(state, until)"]) --> aborted{"state.aborted?"}
    aborted -- "Some" --> stop(["return"])
    aborted -- "None" --> quiesce{"ffi_vm.quiesce"}
    quiesce -- "Error(Nil)" --> abort["abort: the VM never<br/>became quiescent"]
    quiesce -- "Ok" --> drain["drain: integrate each Inbound"]
    drain --> wrote{"transactions_cell moved?"}
    wrote -- "yes" --> safety["safety: oracle.safety,<br/>add tombstones"]
    wrote -- "no" --> choose
    safety --> choose{"choose: ready set"}
    choose -- "Release(ready)" --> budget{"max_steps or<br/>max_steps_per_instant passed?"}
    budget -- "yes" --> abort2["abort: step budget or livelock"]
    budget -- "no" --> release["release_one:<br/>deliver, fire, send or answer"]
    release --> start
    choose -- "Jump(deadline)" --> jump["jump: now_cell = deadline"] --> start
    choose -- "Rest" --> rest["jump to until"] --> stop
```

Determinism rests on what this loop controls, so the rules below are the part
to take from it.

1. **Quiesce.** `sim_ffi:quiesce` waits for `total_active_tasks_all` to read 1
   across three yields. It then confirms with two passes over every process,
   requiring every process to be `waiting` with the same reductions in both.
   The statistic is only a hint: it does not count a process inside a dirty
   NIF, and every SQLite call is one. It is also summed without a lock, so a
   process moving between schedulers can be missed, which once let an
   unregistered op process read as idle on CI.
2. **Drain.** `integrate` files each `Inbound`. A parcel joins its sender's
   queue, an arming joins the wheel at `now + delay`, a request runs its
   three checks (`request_checks`) and joins `sends`, an answer joins
   `answers`.
3. **Choose.** `ready` lists the head of each sender's parcel queue, every
   timer at or before `now`, every parked request and every parked answer.
   The list is sorted by a key that does not depend on BEAM scheduling, and
   `pick` indexes it with the run's `Rng`. With `NetDelay` enabled, one choice
   in four excludes the network. When nothing is ready, time jumps to the
   earliest timer if that is within `until`.
4. **Release.** Exactly one event happens, its trace line is appended, and the
   loop returns to step 1.

Keys carry the rule that makes replay exact. A parcel's key is its sender's
tag, target, label and a sequence per that stem; a request's key is its node
and content; a timer's key is its deadline and the arming role. Request ids
are assigned at release. Only the head of a sender's queue is ready, so one
sender's parcels keep program order.

Ask replies, self-sends, weft-internal wakes and run outcomes, the event
fan-out, the notifier's wake-ups and supervisor traffic are not parked. Each is
caused by one released event and settles inside its step.

## Pipeline: one exchange with the mailbox

A daemon's real `mailbox_client` frames the request and parses the response.
The connection `world.dialer` returns reports the bytes as `Requested` and
blocks its reader on a `Wire` subject. The faults live on the two arms below.

```mermaid
flowchart TB
    dial{"mailbox_down_cell = 1?"} -- "yes" --> failed["Error(ConnectFailed)"]
    dial -- "no" --> req["Requested: net.read_request,<br/>request_checks, parked in sends"]
    req --> send["release: FromSend"]
    send --> drop{"DropKey armed?"}
    drop -- "yes" --> dropped["no answer, reader waits for its<br/>Waiting deadline: Error(TimedOut)"]
    drop -- "no" --> dec{"net.Decoded?"}
    dec -- "Undecodable" --> refuse["answers: Refused(refusal)"]
    dec -- "Decoded" --> handle["spawn: mailbox_node.handle,<br/>real service, real long poll"]
    handle --> answered["Answered(id, response)"]
    refuse --> ans
    answered --> ans["release: FromAnswer"]
    ans --> lose{"LoseKey armed?"}
    lose -- "yes" --> lost["applied, answer discarded,<br/>reader times out"]
    lose -- "no" --> lie{"LieKey armed?"}
    lie -- "yes" --> lied["net.lie: truncate, corrupt, 500,<br/>refusal or wrong kind;<br/>record lied and corrupted"]
    lie -- "no" --> honest["world.Data(net.frame(response))"]
```

The two recorded sets feed the excuses. `lied` holds the envelope of an
`Append` whose response was a lie, and `corrupted` holds every envelope in a
lied-about `Batch`. A reader's deadline is rounded up to a whole second
(`sim/world.gleam:515`), because the client computes it from the monotonic
clock, which differs by a millisecond between two runs of one seed.

## Seeds and ops

A seed is a byte string, so a campaign can draw one and a failure can print
one. Byte 0 is the mode (`% 4`: approval and budget), bytes 1 and 2 a
little-endian fault mask, and the rest two-byte ops (op byte, argument byte),
at most `max_ops` (48) (`sim/seed.gleam:43`). The op byte selects by `% op_count`
(38) (`sim/seed.gleam:53`). An op whose class is masked is an honest send or a
short advance, so a seed keeps making progress. `swarm.draw` makes `3 + 2n`
bytes with `n` from 8 to 47.

| Op byte `% 38` | Op | Class |
| --- | --- | --- |
| 0, 1 | `Send`, `Burst` | always |
| 2 to 5 | `Consume`, `Invite`, `Accept`, `Approve` | always |
| 6 | `End` (two argument residues in eight), else `Send` | always |
| 7 | `Raise` | always |
| 8, 9 | `Advance` | always |
| 10 | `ArmStore` | `StoreDaemon` or `StoreMailbox` |
| 11 | `ArmEngine` | `Engine` |
| 12 | `ArmLoss` | `NetLoss` |
| 13 | `ToggleMailbox` | `MailboxDown` |
| 14 | `ArmLie` | `Byzantine` |
| 15 | `SetSkew` | `Skew` |
| 16 | `Forge` | `Peer` |
| 17 | `Exceed` | `Limits` |
| 18 | `Restart` | `Restarts` |
| 19 | `Kill` | `Kills` |
| 20 | `RestoreMailbox` | `Restore` |
| 21 | `CodeInvite` (ADR-016) | always |
| 22, 23 | `CodeAccept`, exact or with one word misheard | always |
| 24 | `Stranger`, which guesses or walks away | always |
| 25 | `ArmEngine` on `RendezvousFailures` or `ReserveRendezvousGuess` | `Engine` |
| 26 | `Publish` (ADR-017) | always |
| 27, 28 | `Ask`: one, two, six or seventeen requests | always |
| 29, 30 | `Decide`: approve or refuse up to four requests | always |
| 31 | `Rotate`, `Unpublish` or `Move` | always |
| 32 | `AcceptChange`, with a new or a stale identifier, or `Race` | always |
| 33 | `Sleep`, or `SetSkew` by 90 or 150 minutes | always, or `Skew` |
| 34 | `ArmJob`: an engine or store fault on one of 32 intro jobs | `Engine` or `StoreDaemon` |
| 35 | `ArmExchange`: losses and lies on one kind of exchange | `NetLoss` or `Byzantine` |
| 36 | `Interrupt`, or `Kill` of an intro process | `Restarts` for a crash, always for a sleep, or `Kills` |
| 37 | `ArmJob` on one of the 15 intro jobs that write | `Engine` or `StoreDaemon` |

Ops 21 to 25 went on the end of the table, so op bytes below 21 kept their
meaning and so did every corpus seed. A `CodeInvite` reports its code to the
runner with an `Issued` message and waits for its run; a `CodeAccept` takes
the other daemon's oldest unentered code from `sim/code_ledger`'s pool, as an
`Accept` takes a file; a `Stranger` claims a recent code's nameplate with
capabilities of its own over node `s`'s dialer.

Ops 26 to 37 went on the end in the same way. The section "Requests to
published names" below describes them.

`NetDelay` has no op: the class turns on the holding rule in `choose`. World
ops (`Advance`, the arms, `Forge`, `Restart`, `Kill`, `RestoreMailbox`) act in
the runner; the rest run in a process `spawn_op` starts, because a call blocks
on an engine whose job the runner has not released. `send`, `invite` and
`accept` retry `attempts` (3) times (`sim/ops.gleam:87`), `retry_ms` (500) apart
(`sim/ops.gleam:90`), under an idempotency key. `api.send_with_key` always gets
no lifetime, so every message lives for the full retention.

Time is a bound on what a seed reaches. A `Sleep` and a sleeping
`Interrupt` pass this bound on the wall clocks, for at most four days in a
run. Nothing else does, and no timer fires during a sleep. What follows is
about a run in which no machine sleeps. `advance_ms` (`sim/seed.gleam:1152`)
moves at most 156,000 ms, so 48 ops and the 900,000 ms `heal_budget_ms`
(`sim/runner.gleam:155`) bound a run at 8,388 virtual seconds, and skew adds
at most 600. That is below the 86,400 s `invitation_window_seconds`
(`limits.gleam:16`), and below the 601,200 s a sender's message lives
(`message_retention_seconds` minus `retention_slack_seconds`,
`limits.gleam:23`, `limits.gleam:34`). It exceeds the 3,600 s
`receipt_window_seconds` (`limits.gleam:102`) only if about 18 of a seed's ops
are advances at the top of their scale.

### Faults

Every fault enters at a production boundary, and every hook is a production
no-op when nothing is armed. A fault is armed in the `Table` and taken once by
the hook that hits it.

| Class | Armed as | Taken by | What the code under test sees |
| --- | --- | --- | --- |
| `StoreDaemon`, `StoreMailbox` | `StoreKey(node)`, `StoreArm(fault, skip)` | `take_store` in `store.transaction` | `StoreDown`: fails before `BEGIN`. `StoreAckLost`: commits, then fails |
| `Engine` | `EngineKey(node, kind)`, `FateArm(fate)` | `engine_hook` | `FailBeforeApply`, or `ApplyThenFail` |
| `NetLoss` | `DropKey(node)`, `LoseKey(node)` | `send`, `answer` | The request never arrives, or the response is discarded after it applied |
| `NetDelay` | `Delay` is `Holding` | `choose` | A timer fires while a request or response is parked |
| `MailboxDown` | `mailbox_down_cell` | `world.dialer` | `ConnectFailed` |
| `Byzantine` | `LieKey(node)`, `LieArm(lie)` | `answer` | Twelve lies (`lie_of`): three framing faults, eight refusals, a wrong kind |
| `Skew` | a skew cell | `world.clock` | One node up to 600 s off |
| `Peer` | none: `forge_op` runs at once | the real mailbox and receiver | `RepeatId`, `StrayAccept`, `StrayReject`, `Garbage` |
| `Limits` | none: `ops.exceed` | `daemon/api` | Eleven inputs at or past a limit |
| `Restarts` | none: `restart` | the supervisor killed | A new tree over the same stores |
| `Kills` | none: `kill` | one child, by registered role | The supervisor's restart; at most two per incarnation of `daemon.kills` (`sim/runner.gleam:1644`), and two on the mailbox |
| `Restore` | none: `restore_mailbox` | the mailbox's tables | Every tombstoned envelope back at its old `seq` |

`seed.job_kinds` (`sim/seed.gleam:1220`) lists 23 of the engine's kinds: an
`ArmEngine` from op 11 never aims at `Retransmit`, `Incidents`,
`IncidentCount`, `IntrosWaiting`, `DrainingInboxes` or `ReleaseRendezvousGuess`. ADR-016's
`RendezvousFailures` and `ReserveRendezvousGuess` are reached by op 25
instead, which has its own op so that adding them did not move any corpus
seed's engine fault.

## The oracle

Safety runs after any step in which `transactions_cell` moved, and three more
checks run when a request is written. Liveness runs after the heal phase. Every
check reads committed rows, so a check that passes says the state a restart
resumes from is right.

| Check | Runs | Claim |
| --- | --- | --- |
| `budget_books` | safety | `used` equals ready and consumed deliveries, `held` equals held deliveries in order, `used` is at most `granted` |
| `rows_decode` | safety | Every relationship and offer blob decodes |
| `active_only` | safety | A delivery exists only on an active or closed relationship |
| `delivered_once` | safety | One payload tag is delivered at most once per daemon |
| `never_resurrected` | safety | The mailbox stores no envelope it tombstoned, restored pairs aside |
| `append_committed` | at write | An `Append`'s bytes are a committed outbox row's |
| `single_inflight` | at write | One `Append` per envelope per daemon is in flight |
| `ack_processed` | at write | An `Ack` names only committed `Processed` rows |
| `outbox_settled` | liveness | Every row is `stored`; a `failed` one only on a closed relationship or a lied `Append` |
| `delivered_and_receipted` | liveness | Every committed message is delivered once on the paired relationship and `received_by_peer`, unless either side closed |
| `queues_drained` | liveness | Every `processed` row is acknowledged; the mailbox holds nothing for a live queue |
| `offers_opened` | liveness | No offer is `provisioning` |
| `pairings_settled` | liveness | No relationship is `joining`; `awaiting` only with a `pending` peer |
| `ops_returned` | liveness | Every op returned, and none accepted an input past a limit |
| `trees_alive` | final | All three supervisors are alive |
| `code_cap` | at write | A daemon at `max_rendezvous_failures` failures opens and claims no slot |
| `one_body_per_index` | at write | Each side of a code run sends one body at each index, so `m4` is released at most once |
| `m4_gated` | at write | No `m4` for a run whose claimant entered other words |
| `first_claim_stands` | at answer | A slot is bound to its first claimant, and its messages go to no other reader |
| `code_contact` | safety | A run whose codes differ consumes no offer and starts no joiner's relationship |
| `guess_bound` | safety | No daemon holds more than `max_rendezvous_failures` guesses inside the window |
| `code_paired`, `code_misheard` | liveness | A code entered while its slot was live and unclaimed, neither side at the cap, ends paired on both sides, or confirmation failed on both if misheard |
| `failure_counted` | after heal | Each daemon holds at least `min(cap, owed)` rows for the runs the wire and the ops show past a reservation without a release |
| `honest_uncounted` | after heal | In a seed no fault touched, no daemon holds more rows than it owes |
| `failures_kept` | after heal | Rows lost inside the window are at most the releases the wire shows |

Requests to published names have their own checks, which the section below
describes.

Each excuse is counted and printed by the swarm:

- `lied_append`: a failed row whose `Append` response was a lie.
- `corrupted_fetch`: a message, receipt, handshake or intro request whose
  envelope reached its reader in a lied-about `Batch`.
- `code_run_faulted`: a code run held to an ending that did not reach it
  while a fault was armed, fired or standing.
- `invitation_over`: a joiner's contact, or its failed `Hello`, whose
  invitation was over at the inviter before a `Hello` consumed it. A
  `Hello` processed in time is never excused. Only a run in which the
  machines slept can have one.
- `failed_after_arrival`: a handshake row that says it failed, although the
  peer has processed its envelope. The record of its append was lost, and
  its deadline passed before the retry. Only a run in which the machines
  slept can have one.
- `intro_untimely`: a request that the named party dropped because its
  clock said that the deadline was too far ahead.
- `intro_too_far`: a request that must wait, because both safe retentions
  are more than a day ahead.
- `intro_proofs_spent`: a request with no proofs left, after a lie about
  postage. No campaign has used it.

The heal phase clears armed faults, brings the mailbox up, zeroes skews, stops
holding the network and lets time run in rounds of `heal_round_ms` (5,000)
(`sim/runner.gleam:158`). It restarts, reconnects and resets nothing, so a stall
a fault caused is still a stall when liveness reads it.

Determinism is checked by `sim.double_run`, which runs a seed twice and compares
snapshots: the event trace, op outcomes, sorted log lines, and a digest of each
row of the listed tables. The list (`sim/runner.gleam:3027`) holds fourteen
daemon tables and nine mailbox tables. The spoken-code and published-name
tables are among them. `fingerprints`, `incidents`, `attempts`,
`send_keys` and `blobs` are not in it, so a divergence only those tables show
is not detected.

## Requests to published names

ADR-017's two sides run as production code: the name keeper, the intro
fetcher, the redeemer, the sender, the solver, the resolver's chain
verifier, and the mailbox's intro queue with its postage checks. Either
daemon can be either side. Each can publish two names: a staffed desk, whose
operator decides, and an unstaffed one, which approves by itself.

```mermaid
sequenceDiagram
    autonumber
    participant N as named daemon
    participant R as sim/runner
    participant Z as sim/zone
    participant Q as requester
    participant M as mailbox

    R->>N: Publish: api.name_create
    N-->>R: Printed(record line)
    R->>R: the zone publishes the line
    R->>Z: chain(name, line, now)
    Z-->>R: a chain signed with ECDSA P-256
    R->>Q: Ask: api.intro_request(SuppliedChain, typed identifier)
    Q-->>R: Saved, or Shown(identifier)
    Q->>M: PutBlob, GetIntroKey, IntroAppend
    M-->>N: Batch
    N->>N: commit, then Ack
    R->>N: Decide: Choosing is reported, then api.intro_approve
    N->>M: GetBlob, then the Hello
```

### What replaces the outside world

- **The zone.** `sim/zone` signs an RFC 9102 chain with real P-256 keys.
  Each daemon verifies it with production's verifier. `config.adjust_resolver`
  replaces only the root anchors. The requester gives the chain as
  `--chain-file` would, so there is no network lookup.
- **The people.** The runner publishes the lines that commands print. It
  also keeps the identifiers that daemons show, and gives one back as text
  when an op approves a change. `ops.ask_one` reads that text with
  `name_record.parse_change_id`, as the command line does. No `ChangeId` is
  made in any other way.
- **Proof of work.** The mailbox stores a difficulty for each queue and has
  no setting for it. The runner installs a trigger that stores the lowest
  one allowed (16 bits) in each new intro queue. Hashing is real, and
  happens inside one step. It takes no virtual time.
- **A sleep.** A deadline is 23 hours away, and a tick a second on both
  daemons would make that more than a million events. `sleep_until` moves
  every wall clock to near a request's deadline and fires no timer, as when
  machines are suspended. The last seconds then pass one at a time.

### Faults

- **On one job:** `ArmJob` fails one kind of engine job. It can also fail
  the first transaction that the job makes.
- **On one exchange:** `ArmExchange` aims at `PutBlob`, `GetIntroKey`,
  `IntroAppend`, `GetBlob` or an intro queue's `Ack`. It can lose either
  half, or tell one lie a number of times. Some lies last until the heal.
- **In the middle of an attempt:** `Interrupt` acts when a job has run or an
  answer has come, before anything else happens. It crashes the daemon or
  puts the world to sleep. It covers the time before and after sealing, on
  each side of an append, and between approval, fetch and redemption.

### Evidence and checks

`sim/intro_ledger` compares the rows before and after each step that wrote,
and checks every request as it is written. It knows what each simulated
person did. It does not believe a state because a row says so. For example:

- `delivered` needs a matching receipt to have reached the daemon.
- The sealed bytes must open with the key pair that the record names.
- A pin may be replaced only with an identifier that the ledger worked out
  for itself from the two rows.
- A proof is counted from the parcels to the solver, and must already be in
  the stored count.

The module doc lists every check, with its exact rule and its excuses. These
are the names that a violation can have:

| Side | Checks |
| --- | --- |
| Requester | `intro_commit`, `intro_evidence`, `intro_pin`, `intro_step`, `intro_ending`, `intro_connected`, `intro_erased`, `intro_sealed`, `intro_append`, `intro_calls`, `intro_proofs` |
| Named party | `intro_received`, `intro_approved`, `intro_fetch`, `intro_redeemed`, `intro_ended`, `intro_acked`, `intro_kept` |
| Both, after the heal | `intro_delivered`, `intro_arrived`, `intro_finished`, `intro_over`, `intro_settled` |

**The deadline is not one rule.** A requester sends nothing at or after it.
The named party may approve and redeem up to and at it, because the code
compares with `time.is_past`. An approved request past its deadline is still
attempted, and fails when the invitation is refused. The check is therefore
that no approval and no contact is committed after the deadline. A fetch
after the deadline is not a violation.

### Order

A redeemer or a sender can start four attempts in one step. All of them
report as their actor, and their first parcels are about different requests.
Without more, their order would be the BEAM's. `runner.task_tag` names such
a process by a digest of what its first parcel carries. The digest leaves
out pids, references and the unique parts of process names. The process
keeps that name, so every later event it causes is ordered by it too.

The race is real and rare. The fixed seed that starts seventeen attempts
was run with the naming turned off. Two of 212 runs differed. In a later
search, one of four VMs found another. There, two `intro_ticket` parcels
with one key were numbered the other way round, and the next `GetBlob` was
for another request. With the naming, none of 212 runs differed. A double
run of 80 focused seeds missed the race in the control, so a double run
alone is weak evidence for a race as rare as this.

### How it was judged

Each mutant changes production code in a scratch copy. Its build starts
with no compiled core, daemon, mailbox or sim. The code MD5 of every module
is then compared with a clean build (`beam_lib:md5`), so a mutant that
changed nothing would be seen.

Two unscripted swarms ran, with one hunt for each mutant until its first
failure. "Focused" is `--focus intro` on generator seed 51, for at most 600
seeds. "Unfocused" is the plain swarm on generator seed 52, for at most 300.
Neither generator seed had been used before. The ops had been changed after
an earlier hunt on seed 11, so its results are not shown. They were better
than these. The numbers in the table count runs from 1.

The fixed seeds are all 30 of `sim.intro_corpus()`, and were run apart from
the swarms. The last column is how many of them caught the mutant. Checks
that are not about published names failed as well for a few mutants, and are
left out.

The swarms ran before three later changes, which do not weaken an `intro_*`
check: the `failed_after_arrival` excuse, which is only about handshake
rows, the last two fixed seeds, and a change to how the ledger passes its
claims. The fixed seeds were run again on every mutant after all three.
`invitation_over` was made narrower after that, and the mutants were not run
again. That change can only turn an excuse into a violation or into another
excuse.
It was checked with 300 focused seeds (generator seed 91) and one
more mutant, in which an inviter refuses about half of the `Hello`s that come
in time. With the old rule, 44 cases were excused as `invitation_over`. With
the new one, 10 were. The same seeds without the mutant had no violations.

| Mutant | Focused | Unfocused | Checks | Fixed seeds |
| --- | --- | --- | --- | --- |
| A pending request can be redeemed | 7 | 8 | `intro_fetch` | 26 |
| A joiner does not check the invitation's deadline | 185 | 46 | `intro_redeemed` | 1 |
| A request can be approved after its deadline | 21 | 126 | `intro_approved` | 1 |
| A request is acknowledged when its commit failed | 84 | survived 300 | `intro_acked`, `intro_arrived` | 1 |
| A request is redeemed twice (the unique index on open contacts is dropped too) | 98 | survived 300 | `intro_redeemed` | 2 |
| The contact and the request's end are two commits | 195 | survived 300 | `intro_redeemed` | 1 |
| The sweep expires approved requests | survived 600 | survived 300 | `intro_ended` | 1 |
| A deleted request does not raise the floor | 2 | 34 | `intro_ended` | 5 |
| An automatic contact gets the requester's description as its name | 2 | 25 | `intro_approved` | 2 |
| The limit on automatic approvals is ignored | 195 | survived 300 | `intro_approved` | 2 |
| A finished request keeps its ticket (the schema check is dropped too) | 2 | 8 | `intro_kept` | 25 |
| A sealed request is sealed again | 2 | 8 | `intro_erased` | 29 |
| The same, with the erasure check turned off | 14 | survived 300 | `intro_append`, `intro_calls`, `intro_sealed` | 3 |
| A request is sealed to whatever key is served | 228 | survived 300 | `intro_acked`, `intro_sealed` | 1 |
| An append is allowed at and after the deadline, with no limit on the call | 19 | 127 | `intro_append`, `intro_calls` | 1 |
| Any receipt means delivered | 14 | 136 | `intro_ending` | 1 |
| A request ends as expired after an append | 2 | 77 | `intro_ending`, `intro_step` | 2 |
| Proofs are not counted | 2 | 8 | `intro_proofs` | 27 |
| The pin is written in a transaction of its own | 24 | 168 | `intro_pin` | 1 |
| The store does not compare the pin | 114 | 126 | `intro_pin` | 1 |
| Any change identifier approves a change | 446 | survived 300 | `intro_pin` | 1 |
| A sealed request keeps its ticket (the schema check is dropped too) | 2 | 8 | `intro_erased` | 29 |
| The shorter retention is two hours shorter | 38 | 58 | `intro_append`, `intro_ending` | 3 |
| A first append does not commit that it began | 2 | 8 | `intro_append`, `intro_ending` | 29 |
| A request may make 1,000 proofs | survived 600 | survived 300 | `intro_proofs` | 1 |
| A change needs no approval | 2 | 126 | `intro_pin` | 3 |
| A failed send is never tried again | 12 | 20 | `intro_delivered` | 5 |
| A failed redemption is never tried again | 19 | survived 300 | `intro_finished` | 7 |
| A lost answer ends a redemption for good | 36 | survived 300 | `intro_ended` | 4 |

There are 29 rows and 28 production mutants, because the reseal mutant was
run twice. The focused swarm finds 26 of the 28, the unfocused one 18,
and the fixed seeds all 28.

- **The survivors.** The focused swarm misses two. The mutant with no limit
  on proofs needs nine failed attempts under a lie that does not end. The
  waits between them add up to more than eight minutes of virtual time.
  Restarts skip the waits, so a fixed seed restarts the requester nine times.
  The mutant whose sweep expires approved requests needs an approved request
  whose invitation cannot be fetched, and then a sleep past its deadline.
  The earlier hunt found it after 48 seeds, so it is rare and not out of
  reach. The unfocused swarm spends about a third of its ops on published
  names, and misses the mutants that also need a fault in one particular
  job or exchange.
- **What the judging changed.** The first version of the ops left several
  mutants alive, because the faults they needed were too rare. No check was
  added for them. Op 37 aims faults at the jobs that write. One question in
  64 asks seventeen times, one lie about fetched invitations lasts until
  the heal, and a sleep at a point can happen only where a deadline
  matters.
- **A mutant that did nothing.** The first mutant that redeemed twice also
  survived. The unique index on open contacts (ADR-011) still stopped the
  second contact. The mutant in the table drops that index too.
- **A fixed seed that was changed.** The fixed seeds first missed the pin
  that has a transaction of its own. The lost answer came only after a pin
  existed. Two steps of that seed were swapped, so that it now comes at
  first contact.
- **One mutant can no longer be seen.** When this table was made, only the
  join's own check kept a contact from being made after the deadline. The
  engine now checks the sealed deadline as well (`join_in_time`). The
  simulated requester uses one value for both, so removing the join's check
  changes nothing here. `formal/tla` has a mutant for each check.
- **The rarest finds.** The mutant that accepts any change identifier took
  446 seeds, and the one that seals to whatever key is served took 228. A
  short campaign can miss either, so the fixed seeds matter most for these.

## Judging the harness

Every number below was printed by the tool named, at `632db2f`, unless a row
says otherwise. Wall-clock throughput ranged from 4.31 to 7.51 seeds/s across
these campaigns; runs-to-find does not depend on it.

### Blind recall

Each row reverts one fix by hand in a scratch worktree and runs, from
`packages/sim`:

```sh
ERL_FLAGS="+t 10000000" gleam run -m sim/swarm -- --seed S --runs N --keep-going
```

The harness is unmodified and gets no hint. The unmodified tree printed no
failure over the same ranges: seed 1 with `--runs 5000`, seed 2 with `--runs
2000`, each with the excuses `lied_append` (12 and 2) and, on seed 1,
`corrupted_fetch` (3). "First find" is the run index the census printed,
counted from zero.

| Fix | Revert | Seed 1 | Seed 2 | Violation named |
| --- | --- | --- | --- | --- |
| Stale session after send | In `relationship.send`, bind the sealed link as `_sealed`, so the plan keeps the pre-send session | run 4 of N = 2000 | run 13 of N = 2000 | `delivered_and_receipted: b message # delivered # times` (seed 1), `a message` (seed 2) |
| Processed id and digest | In `engine.handle_envelope`, `Some(_stored) -> repeat(state, ref)` | not found, N = 5000 | not found, N = 2000 | none |
| Carrier re-bootstrap after `SidecarRestarted` (`3035697`) | In `carrier.followed`, `tor.SidecarRestarted -> sm.keep(data)` | not found, N = 2000 | not found, N = 2000 | none |
| Expired-message payloads (`42d4f6f`) | In `store_application`, the expired arm stores `Delivered(status: plan.Expired)` and an `Audit` | not found, N = 2000 | not found, N = 2000 | none |
| Implicit accept (`42d4f6f`) | earlier measurement, not rerun | run 730 | | |
| Description bound (`42d4f6f`) | earlier measurement, not rerun | run 1 | | |
| Scheduler claims (`3035697`) | earlier measurement, not rerun | run 30 | | |
| H1, clock skew | earlier measurement, not rerun | run 32 | | |
| H2, repeated id | earlier measurement, not rerun | run 817 | | |
| Re-served repeat, restore class | earlier measurement, not rerun | run 23 | run 9 | |

That is seven of ten found. Each revert was confirmed to change behaviour apart
from the swarm: core prints `128 passed, 6 failures` under stale session and `186 passed, 2
failures` under expired payloads (`hardening_test`, `dedup_test`), and the carrier revert fails 3 restart tests
in `workers_test`. The digest revert fails no test anywhere: the daemon suite
prints `157 passed, no failures`.

The three misses are harness gaps, each for a different reason.

- **Processed id and digest.** The arm (`engine.gleam:1341`) needs one envelope
  id to arrive with different bytes after a `Processed` row exists. The only
  source is a `Corrupt` lie on a `Batch` followed by the intact copy being
  fetched again, so the mailbox must keep the envelope past a corrupted round.
  The line was not executed in 500 swarm seeds under coverage. By reading, a
  message lost that way would also be excused, since `corrupted_fetch` matches
  its envelope. Both the swarm and the daemon suite miss this rule, so no test
  anywhere defends it.
- **Carrier.** The runner starts each daemon with `tor: None`, so the carrier is
  `Unused`, never subscribes to the sidecar and never reaches `followed`
  (`carrier.gleam:429`). `workers_test` is what defends the fix.
- **Expired payloads.** The arm (`relationship.gleam:930`) needs a message past
  its `expires_at`, and the bound in "Seeds and ops" leaves a run about 590,000
  virtual seconds short. `sim/forge` also seals with the full lifetime
  (`sim/forge.gleam:192`). No oracle check would notice a stored expired
  payload. `hardening_test` is what defends the fix.

### Mutation score

44 mutants of the core state machines ran against `gleam test` in
`packages/core`, one at a time, in a scratch copy, on a tree that printed
`188 passed, no failures`. The list below was fixed before any ran, cut from 62
for time; the 18 cut unrun are not in the denominator. Exit code 0 is a
survivor.

**Attempted 44, killed 29, survived 15: 65.9%.**

| Id | Mutation | Core tests | Swarm, seed 1, N = 300 |
| --- | --- | --- | --- |
| R01 | `budget`: drop the clamp | killed | |
| R02 | `join`: drop the expiry check | killed | |
| R03 | `join`: drop the description bound | killed | |
| R04 | `join`: drop the carrier admission | **survived** | not found |
| R06 | `approve`: become `AwaitingAccept` | killed | |
| R07 | `decline`: `Closed(ClosedLocally)` | killed | |
| R09 | `close`: drop the `Close` row | killed | |
| R11 | `deliver`: keep the pre-receipt session | killed | |
| R12 | `send`: drop the size checks | **survived** | run 4, `delivered_and_receipted`, `ops_returned` |
| R13 | `lifetime_seconds`: allow widening | **survived** | not found |
| R15 | `check_answerable`: `>` to `>=` | killed | |
| R16 | `check_answerable`: drop expiry | killed | |
| R18 | `in_active`: `Close` stays `Active` | killed | |
| R19 | `in_active`: a receipt marks nothing | killed | |
| R20 | `in_awaiting`: `Accept` stays waiting | killed | |
| R21 | `in_awaiting`: `Reject` as `ClosedByPeer` | killed | |
| R22 | `in_awaiting`: a receipt accepts | **survived** | not found |
| R23 | `in_pending`: any message activates | killed | |
| R24 | `store_application`: deliver an expired message | killed | |
| R25 | `store_application`: drop `RepeatedMessage` | killed | |
| R26 | `admit`: `<` to `<=` on the budget | killed | |
| R27 | `admit`: off by one on held | killed | |
| R28 | `raise_budget`: drop the ceiling | **survived** | not found |
| R31 | `deliver`: drop the fingerprint | killed | |
| R33 | `seal_message`: row deadline is `now` | killed | |
| O01 | `create`: drop the description bound | killed | |
| O02 | `expire`: negate the deadline test | **survived** | not found |
| O03 | `redeem`: ignore the deadline | **survived** | not found |
| O04 | `recognise_retry`: `&&` to `\|\|` | **survived** | not found |
| O05 | `consume`: drop `check_not_ours` | killed | |
| O06 | `consume`: drop `check_names` | **survived** | not found |
| O07 | `consume`: drop the carrier admission | killed | |
| O08 | `approve_as_agreed`: `OperatorApproves` approves | killed | |
| M01 | `payload_fits`: `<=` to `<` | **survived** | not found |
| M02 | `description_fits`: `<=` to `<` | **survived** | not found |
| M03 | `content_type_fits`: `<=` to `<` | **survived** | not found |
| M04 | `receipt_ids`: allow an empty list | **survived** | not found |
| M05 | `receipt_ids`: off by one on the bound | killed | |
| P01 | `is_outbound`: no `Transmit` | **survived** | not found |
| P02 | `is_visible`: a held delivery wakes | **survived** | not found |
| X01 | `due_at`: `<` to `<=` | killed | |
| X02 | `check_bounds`: `>=` to `>` | killed | |
| X03 | `check_kind`: retransmit on `Closed` | killed | |
| X04 | `is_retransmitted`: receipts too | killed | |

No survivor is strictly equivalent. P01 and P02 change a `Plan`'s effects, but
the nudges are advisory: without `Transmit` the scheduler's tick still sends the
row, and a spurious wake only causes an extra read. The gap is that core
asserts no effect list. The other
13 are real test gaps in core:

| Survivors | What is unasserted | Why the swarm does not cover it |
| --- | --- | --- |
| M01, M02, M03 | An input exactly at a bound is accepted | `ops.exceed` says an input at a limit must be accepted, but only `past` checks an outcome: a refusal at the limit passes `ops_returned`. A false pass in the harness |
| R12 | `send` refuses oversized input | Covered: the swarm kills it |
| R13 | A lifetime cannot widen past retention | `api.send_with_key` always passes no lifetime |
| R04 | `join` refuses a disallowed endpoint | Every invitation names the onion mailbox under `TorOnly` |
| R22 | A receipt in `AwaitingAccept` changes nothing | `sim/forge` forges only on an `Active` session, and an honest receipt cannot arrive there |
| R28 | `raise_budget` stops at the ceiling | No find in 300 seeds; not extended, and whether `RaiseHuge` ran is not established |
| O02, O03 | Expiry of an offer | The time bound in "Seeds and ops"; `engine.expire_offers` calls `expire` only on rows past their deadline |
| O04, O06, M04 | A retried initial with another digest, a `Hello` naming another invitation, an empty receipt list | No forgery produces them |

### Coverage

Line coverage under the DST alone, from the Erlang `cover` driver
`scripts/dst/cov.erl`. The swarm figures come from one small module beside it
that runs the unmodified `cov:only` on seeds 0 to 499 of generator 1:

```erlang
-module(dst_swarm).
-export([swarm_test_/0]).
swarm_test_() ->
    {timeout, 36000, fun() ->
        [ 'sim@runner':run(S, {options, quiet}) || S <- 'sim@swarm':seeds(1, 0, 500) ],
        ok
    end}.
```

```sh
cd packages/sim && gleam test
erlc -o "$COV" ../../scripts/dst/cov.erl "$COV/dst_swarm.erl"
erl +t 10000000 -noshell -pa build/dev/erlang/*/ebin -pa "$COV" \
  -eval 'cov:run(["corpus.txt", "daemon", "mailbox", "core"])'
erl +t 10000000 -noshell -pa build/dev/erlang/*/ebin -pa "$COV" \
  -eval 'cov:only(["swarm.txt", "dst_swarm", "daemon", "mailbox", "core"])'
```

| Set | Corpus and regressions (11 tests) | Swarm, 500 seeds |
| --- | --- | --- |
| Daemon package, all modules | 45.9% (1250/2724) | 47.6% (1296/2724) |
| Mailbox package, all modules | 53.5% (371/693) | 54.5% (378/693) |
| Core package, all modules | 74.7% (1215/1627) | 77.9% (1267/1627) |
| Daemon runtime, modules below | 69.6% (1049/1508) | 72.7% (1097/1508) |
| Mailbox runtime, modules below | 62.2% (285/458) | 63.8% (292/458) |
| Both runtimes | 67.9% (1334/1966) | 70.7% (1389/1966) |

The audit's target for both runtimes, 90%, is not met. Per module, swarm column:

| Module | Coverage | Zero-call functions |
| --- | --- | --- |
| `daemon/engine` | 80.3% (256/319) | `incidents/2`, `quarantine/3`, `retransmit_one/3` |
| `daemon/store` | 79.6% (304/382) | `copy_row/3`, `end_schedule/2`, `incident_record/1`, `incidents/2`, `parse_incident_kind/1` |
| `daemon/scheduler` | 84.1% (106/126) | `start/2` |
| `daemon/fetcher` | 87.4% (90/103) | |
| `daemon/fetch_manager` | 90.9% (30/33) | `start/2` |
| `daemon/provisioner` | 97.3% (36/37) | `start/2` |
| `daemon/carrier` | 10.9% (11/101) | `begin/1`, `dial_onion/5`, `followed/2`, `handle/3`, `run/1`, `settled/2`, and others |
| `daemon/node` | 76.0% (73/96) | `stop/1`, `wait_for_lock/3`, `start_offline/1`, `classify_failure/1` |
| `daemon/mail` | 73.5% (25/34) | `direct/1`, `name/1` |
| `daemon/transport` | 36.0% (9/25) | `dial_loopback/2`, `from_socket_error/1` |
| `daemon/mailbox_client` | 81.2% (39/48) | |
| `daemon/api` | 49.0% (73/149) | `invite_ticket/4`, `accept_ticket/3`, `incidents/2`, `subscribe/2`, `store_blob/3`, `fetch_blob/3`, and others |
| `daemon/events` | 81.8% (9/11) | `subscribe/2` |
| `daemon/status` | 93.3% (14/15) | |
| `daemon/lock` | 75.9% (22/29) | `handle/2` |
| `mailbox/coordinator` | 80.0% (24/30) | `create_grant/4` |
| `mailbox/node` | 92.1% (35/38) | |
| `mailbox/notifier` | 100.0% (27/27) | |
| `mailbox/service` | 58.7% (88/150) | `remove_queue/3`, `store_blob/5`, `fetch_blob/4`, `place_blob/4`, `insert_blob/5` |
| `mailbox/store` | 74.3% (110/148) | `delete_queue/2`, `put_blob/7`, `live_blob/3`, `blob_record/2` |
| `mailbox/sweeper` | 88.9% (8/9) | `start/1` |
| `mailbox/http` | 0.0% (0/56) | all (`serve/2`, `route/2`, and others) |

These zero-call functions bound what a pass can claim:

- **End-to-end retransmit (ADR-006) is not exercised.** `retransmit_one/3`,
  `copy_row/3`, `resend_receipt/5` and `retransmit/4` are never called, because a
  run reaches the receipt window only with an unlikely draw (see "Seeds and
  ops"). A message a lie lost is excused by `corrupted_fetch` rather than
  delivered by its retransmit.
- **Quarantine (ADR-010) is not exercised.** `quarantine/3` needs one envelope to
  fail more than `max_process_attempts` (5) times (`limits.gleam:121`), and each
  armed fault fires once.
- **Incident records are written and never read.** `incident_record/1` and
  `incidents/2` have no call, and no oracle check reads the `incidents` table.
- **Tickets (ADR-009) and the sidecar** are not driven, as the carrier row and
  the blob functions show.

`core/relationship`'s `in_pending/3` and `core/offer`'s `recognise_retry/4` are
also at zero: no generated op sends a message to a pending inviter or a second
initial message to a consumed offer, in these 500 seeds.

## Concurrency

The runner is one process, and quiescence makes every other process a function
of what the runner released. The table says which process owns what while a run
goes on.

| Process | Owns | Rule |
| --- | --- | --- |
| Runner | `State`, `Cells` writes, keepers, the wheel | Writes cells and the table only at quiescence, between steps |
| Daemon and mailbox actors | Their production state | Every cross-actor send parks; nothing is delivered until the runner releases it |
| Op process (`who`: `op<n>`) | One blocking `daemon/api` call | Reports `Finished`; reads the current handle from the shared table on each attempt |
| Request process (`who`: `req<n>`) | One `mailbox_node.handle` | A long poll blocks only this process |
| Connection reader, a run's task | One exchange | Blocks on its `Wire`; its first request's key is its ordering role (`net:<key>`) |

Three rules follow.

- **Time.** Only the runner moves `now_cell`, and it moves forward. A due timer is
  an event like any other, so a timer's firing is ordered by the seed.
- **Draws.** The engine is the only process that draws from a daemon's `suite`
  during a run, and the runner orders its jobs. The forger has its own suite per
  op index.
- **Supervisors count wall time.** Their restart intensity is the one thing the
  virtual clock does not reach, which is why kills have a budget.

## Known gaps

- Not driven: the Tor carrier, the local API socket and CLI, mist and
  `mailbox/http`, `node.stop`, pairing by ticket alone (a ticket is driven
  only as a spoken code's hand-off), a `--rendezvous` other than the
  joiner's own mailbox, and the sweeper's expiry of envelopes.
- A byzantine mailbox can alter one answer but cannot serve two different
  bodies at one rendezvous index, so the drivers' first-message rule is
  exercised only by `one_body_per_index` catching a side that steps again.
  The failure rows carry no run, so the counting checks are by count per
  daemon.
- Not reached in the measurements above: end-to-end retransmit, quarantine,
  offer and message expiry, the digest-mismatch arm.
- An at-limit input that is refused passes (`ops.exceed`).
- `sim/swarm` exits 0 whatever it finds, so a caller must read its census.
- Five tables are outside the double-run snapshot, and four engine kinds outside
  `ArmEngine`.
- Published names are driven only with a supplied chain. The DNS and web
  lookups, the gate on how many run at once (`daemon/lookups`), the wait for
  Tor, `name_live`, the CLI and the local API are not. A record vouched for
  by the web origin, and a pin that moves between the two, are therefore
  never seen.
- Both sides share one mailbox. A changed record can name another port of
  it, or another queue, but never another mailbox.
- The end of the 49-hour key overlap, and a sent request's deletion after a
  week, are not reached. The first needs two days of running time and the
  second a week. A key that a removed or rotated name no longer holds is
  therefore never asked for. The limits of 60 appends an hour and 256
  pending requests are not reached either.
- A lying mailbox never gives a correct receipt for a request that it then
  throws away. Nothing could tell that from a slow named party.
- The `Corrupt` lie's interaction with `corrupted_fetch` is from reading the code;
  no campaign reached it.
- The fresh-context review that `docs/dst/plan.md` item 9 names is not part of
  this document, and the rows marked "earlier measurement" were not rerun.
