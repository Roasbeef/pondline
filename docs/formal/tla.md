# TLA+ models of the scheduler, the fetcher and the rendezvous

Two parts of the daemon have concurrency arguments that live only in
comments: the delivery scheduler's per-run claims and `Held` pacing, and
the fetcher's rule of acknowledging only what the store committed. The
package doc said so of the first: the `Held` pacing and per-run claims
"have no test" (`packages/daemon/CLAUDE.md`, Invariants). The models in
`formal/tla/` check both arguments exhaustively with TLC, within stated
bounds, and every property they check is shown to fail on a mutant that
reintroduces the hazard it guards against.

Neither model found a violation against the current code. The scheduler
holds every safety property and its liveness property; the fetcher, as it
stands after `ef9d5c2` (acknowledge before the liveness check) and the
fetch manager's draining reconcile, holds its safety properties and
delivers every committed acknowledgement. The pre-`ef9d5c2` fetcher is kept
as a mutant, and TLC finds the `closed_queue_unacked` liveness violation in
it. The model also shows that each half of that fix is necessary on its
own (see [The closed-queue gap](#the-closed-queue-gap)).

Two more models cover the spoken-code rendezvous of ADR-016: the mailbox's
slot table, and the daemon's durable count of failed confirmations under
crashes and a hostile mailbox. The second found that the count, as first
written, let a guess at the code go uncounted on four paths, three of them
with no crash. The count was redesigned as a reservation made before the
guess can leave, and the model holds that design to exactly
`MaxFailures` guesses per window (see [Rendezvous](#rendezvous)).

## How to run

```sh
formal/tla/check.sh                       # every configuration
formal/tla/check.sh Fetcher SchedulerLive # named configurations only
make formal                               # every formal/*/check.sh
```

The script translates the PlusCal in `Scheduler.tla` and `Fetcher.tla`
(`pcal.trans -nocfg`), runs TLC with `-workers 2` on each configuration,
and compares each result with the one its `plan` expects: a configuration
of the current design must pass, each mutant must fail on its named
invariant or on liveness, and anything else (an unexpected violation, a
deadlock, a TLC error) exits non-zero. Each line it prints gives the
distinct states, the search depth and, for a violation, the length of
TLC's trace. `TLA2TOOLS` names the jar (default
`~/tools/tla2tools.jar`) and `TLC_WORKERS` the worker count. The scheduler
and fetcher figures below were first taken with TLC 2.19 on Java 1.8; the
rendezvous figures, and the last full run (exit 0, 27 min 44 s), with a
2026.11 build of TLC on Java 21, where `Scheduler` alone took 19 minutes.
TLC's working files go to a temporary directory the script removes, and
TLC runs with `-noGenerateSpecTE`, so a violation writes no
`*_TTrace_*` file. A run leaves nothing behind in `formal/tla/` except the
translation.

Two details of the script matter on newer TLC. It recognises both
spellings of a liveness failure ("Temporal properties were violated" and
the newer "Temporal property X was violated"); the second alone used to
read as an error. And the plan loop marks its own end, so a run whose loop
is killed part way exits non-zero rather than reporting every
configuration as expected.

The translation is committed, so the `.tla` files read without running the
translator; `check.sh` regenerates it in place, so an edit to the PlusCal
that was not re-translated shows up as a diff.

## Scope

**`Scheduler.tla`** models the scheduler actor
(`packages/daemon/src/daemon/scheduler.gleam`) and what it talks to:

- the actor's one mailbox, holding `Tick`, `Nudge`, its own
  `Finished(row, Refused)` and what each run's relay pushes;
- concurrent `weft` runs, each sending a batch, completing tasks as
  Accepted, Refused or Transient, ending at a deadline (`Abandoned`, or
  `NeverStarted` as a fault) or lost (`RunLost`, a fault), each pushing its
  outcomes and then exactly one end marker;
- the store's outbox (`status`, `attempts`, `next_attempt_at`), with
  `record_send` answering Ok, Error before it writes, or Error after it
  writes (the engine's `ApplyThenFail`);
- the periodic timer, which is also the clock: a firing is time passing;
- other engine clients committing rows with or without a nudge, and a
  Tick's `retransmit` committing copies of stored rows;
- a scheduler crash and supervisor restart.

**`Fetcher.tla`** models one inbound queue
(`packages/daemon/src/daemon/fetcher.gleam`):

- the fetcher's `weft/state_machine` (Acking, Polling, BackingOff) and its
  mailbox;
- the work inside each one-task run, one engine or mailbox call per step:
  `engine.unacked`, the mailbox `Ack`, `engine.mark_acked`, the long-poll
  `Fetch`, and `engine.process` per envelope, each able to fail before or
  after its effect;
- the run deadline and a lost run, at any step;
- the BackingOff state timeout;
- the fetch manager, which starts a fetcher for a live queue and, for a
  retired queue that still owes acknowledgements, a draining one;
- the relationship closing, envelopes arriving, and a daemon crash.

Nothing else in the daemon is modelled: not the protocol core, the mailbox
server, message bytes, other queues, or offers.

## Properties

### Scheduler

| Name | Kind | Statement |
|---|---|---|
| `OneOwner` | invariant | A row with an unsettled task in run s (still sending, or its outcome still in the mailbox) is claimed `Sending(s)`, and a row whose `Finished` is queued is claimed `Expiring`. This is "at most one claim per envelope" made precise: one claim, held by the right owner. |
| `NoDoubleSend` | invariant | No row is being sent by two runs at once. |
| `NoStaleRelease` | invariant | An end marker never releases a claim its own run does not hold. |
| `HeldUntilTick` | invariant | A row whose record failed is not dispatched again before the next Tick is handled. |
| `NoBusyLoop` | invariant | Between two timer firings a row is started at most once, plus once per run fault or restart in that period. |
| `SendCommitted` | invariant | A run only ever holds rows the store committed. |
| `TypeOK` | invariant | The state has the declared types. |
| `Settles` | liveness | Every queued row is eventually stored or failed, under weak fairness of the actor, the runs and the timer. |

### Fetcher

| Name | Kind | Statement |
|---|---|---|
| `NoAckBeforeCommit` | invariant | The mailbox deleted only envelopes the store committed as processed. |
| `StoreAckConsistent` | invariant | The store marks acked only envelopes it processed and the mailbox deleted. |
| `NothingOwedAtRest` | invariant | Once no fetcher runs and the fetch manager has no reason to start one, nothing committed is unacknowledged. It is the safety shadow of `AllAcked`, kept because breadth-first search gives its shortest trace. |
| `AllAcked` | liveness | Every committed envelope is eventually acknowledged, under weak fairness of the machine, the worker, the timer and the fetch manager. |
| `TypeOK` | invariant | The state has the declared types. |

## Configurations and results

Every scheduler configuration has two run slots, `MaxInFlight = 2` and
`MaxAttempts = 1` (a row past one failed attempt is past its deadline).
Every fetcher configuration has three envelopes, one in the mailbox at the
start, and up to two crashes unless noted.

There are 18 configurations: 4 of the current design and 14 mutants. The
pass configurations below were run with `TLC_WORKERS=2`, and their state
counts are exact and repeat from run to run.

| Configuration | What it checks | Distinct states | Depth | Time |
|---|---|---|---|---|
| `Scheduler` | every safety invariant, two queued rows, one late row, record failures, a run fault and a restart | 20108516 | 31 | 12 min 16 s |
| `SchedulerCopies` | every safety invariant, with a retransmit copy | 2700012 | 27 | 1 min 36 s |
| `SchedulerLive` | `Settles` | 163306 | 22 | 8 min 50 s |
| `Fetcher` | every fetcher invariant and `AllAcked` | 31453 | 30 | 4 s |

## Mutation table

Each mutant is a constant switch in the model, named in the configuration
file's first line. The first group mirrors the scheduler fixes of commit
`3035697` and the fetcher fix of `ef9d5c2`; the rest show that the
remaining properties are not vacuous. "Trace" is the length of TLC's
counterexample in states; for a liveness violation it counts the states up
to and including the loop.

| Mutant | What it reintroduces | Fails on | Trace |
|---|---|---|---|
| `SchedulerMutBatch` | claims keyed per batch, as before `3035697`, no run faults | `NoDoubleSend` | 9 |
| `SchedulerMutBatchOwner` | claims keyed per batch, with `NeverStarted` | `OneOwner` | 6 |
| `SchedulerMutBatchStale` | claims keyed per batch: a marker releases a claim it does not own | `NoStaleRelease` | 6 |
| `SchedulerMutAnyEnd` | any end marker releases every `Sending` claim | `NoDoubleSend` | 6 |
| `SchedulerMutImmediate` | a failed record drops the claim and the row is resent at once, as before `3035697` | `HeldUntilTick` | 4 |
| `SchedulerMutStorm` | a failed record drops the claim: the H3 send storm | `NoBusyLoop` | 4 |
| `SchedulerMutSticky` | a Tick never releases a `Held` claim | `Settles` (liveness) | 10 or 11 |
| `SchedulerMutPlan` | dispatch reads a row before its commit | `SendCommitted` | 2 |
| `FetcherMutBeforeAck` | liveness checked before the ack and no draining, as before `ef9d5c2` | `AllAcked` (liveness) | 16 |
| `FetcherMutBeforeAckRest` | the same with no crashes, for the shortest trace | `NothingOwedAtRest` | 9 |
| `FetcherMutNoDrain` | ack first, but no draining | `NothingOwedAtRest` | 8 |
| `FetcherMutDrainOnly` | draining, but liveness checked before the ack | `AllAcked` (liveness) | 16 to 18 |
| `FetcherMutBatch` | acknowledge the fetched batch instead of the store's rows | `NoAckBeforeCommit` | 11 |
| `FetcherMutBatchStore` | the same, checked at the store | `StoreAckConsistent` | 12 |

A mutant's distinct-state count and a liveness trace's length change from
run to run, because TLC stops at whichever worker finds the violation first.
The length of an invariant's trace did not change across the runs compared,
since breadth-first search reaches each violation at the same depth.

TLC's own lines for each, from `check.sh`'s run:

```
ok   Scheduler                expect=pass               got=pass               distinct=20108516 depth=31 time=12min 16s
ok   SchedulerCopies          expect=pass               got=pass               distinct=2700012 depth=27 time=01min 36s
ok   SchedulerLive            expect=pass               got=pass               distinct=163306 depth=22 time=08min 50s
ok   SchedulerMutBatch        expect=NoDoubleSend       got=NoDoubleSend       distinct=2348 depth=9 trace=9 time=02s
ok   SchedulerMutBatchOwner   expect=OneOwner           got=OneOwner           distinct=1253 depth=7 trace=6 time=02s
ok   SchedulerMutBatchStale   expect=NoStaleRelease     got=NoStaleRelease     distinct=689 depth=6 trace=6 time=01s
ok   SchedulerMutAnyEnd       expect=NoDoubleSend       got=NoDoubleSend       distinct=1513 depth=7 trace=6 time=01s
ok   SchedulerMutImmediate    expect=HeldUntilTick      got=HeldUntilTick      distinct=45 depth=4 trace=4 time=01s
ok   SchedulerMutStorm        expect=NoBusyLoop         got=NoBusyLoop         distinct=45 depth=4 trace=4 time=01s
ok   SchedulerMutSticky       expect=liveness           got=liveness           distinct=2501 depth= trace=11 time=09s
ok   SchedulerMutPlan         expect=SendCommitted      got=SendCommitted      distinct=2 depth=2 trace=2 time=01s
ok   Fetcher                  expect=pass               got=pass               distinct=31453 depth=30 time=04s
ok   FetcherMutBeforeAck      expect=liveness           got=liveness           distinct=32918 depth= trace=16 time=04s
ok   FetcherMutBeforeAckRest  expect=NothingOwedAtRest  got=NothingOwedAtRest  distinct=396 depth=9 trace=9 time=01s
ok   FetcherMutNoDrain        expect=NothingOwedAtRest  got=NothingOwedAtRest  distinct=432 depth=8 trace=8 time=01s
ok   FetcherMutDrainOnly      expect=liveness           got=liveness           distinct=34164 depth= trace=16 time=04s
ok   FetcherMutBatch          expect=NoAckBeforeCommit  got=NoAckBeforeCommit  distinct=1854 depth=11 trace=11 time=01s
ok   FetcherMutBatchStore     expect=StoreAckConsistent got=StoreAckConsistent distinct=2768 depth=12 trace=12 time=01s
check.sh: every configuration gave its expected result
```

### The stale end marker, as TLC found it

`SchedulerMutBatch` (claims keyed per batch as before `3035697`, no run
faults) reproduces the interleaving the package doc said no test could
build, "a failed record, a resend into a newer run and an old marker", in
nine states:

1. The first Tick dispatches rows 1 and 2 into run 1.
2. Row 1 is Accepted; `record_send` answers Error, so row 1 is `Held`.
3. The timer fires and its Tick releases the hold; row 1 goes into run 2
   while run 1 is still sending row 2.
4. Run 1's deadline abandons row 2 and queues run 1's end marker.
5. The scheduler handles row 2's Transient outcome, then run 1's marker.
   Keyed per batch, the marker releases every row of run 1, row 1
   included, although run 2 holds it.
6. The dispatch that ends `close` starts row 1 in run 1's recycled slot
   while run 2 is still sending it, and `NoDoubleSend` fails.

With the current `close` (`close` at `scheduler.gleam:703`, its filter on
`Sending(sink:)` at `scheduler.gleam:707`), step 5 releases only run 1's
own `Sending` claims, and row 1 stays with run 2.

`SchedulerMutBatchOwner` and `SchedulerMutAnyEnd` find a shorter path to
the same hazard, with no failed record at all: a run whose deadline reports
`NeverStarted` for both rows. The first `NeverStarted` deletes row 1's
claim and the dispatch that follows puts row 1 into a newer run (in
`conclude`, the `Unattempted` arm at `scheduler.gleam:689`); the old run's end
marker then releases row 1 although the newer run holds it. The per-run
claim closes this path too, which the comments did not mention.

### The H3 send storm

`SchedulerMutStorm` (a failed record drops the claim, as before `3035697`)
starts row 1 twice without the clock moving: sent, Refused, the record
fails, and the dispatch that ends `finish` resends it at once. Each further
failure adds a start. With `Held`, the resend waits for a Tick handled
after the failure. A Tick that fires while the failing record is written
arrives in the mailbox behind the outcome being handled, so the period
boundary always falls between a send and the resend it releases, and
`NoBusyLoop` holds with a bound of one start per row per period: the "one
resend per period" of the comment at `scheduler.gleam:87`.

### The closed-queue gap

`FetcherMutBeforeAck` is the fetcher before `ef9d5c2`: `begin_round`
checked liveness first and the fetch manager started fetchers only for
live queues. TLC reports `AllAcked` violated, and `FetcherMutBeforeAckRest`
gives the shortest trace, with no crash and no fault:

1. The first round's ack run finds nothing to acknowledge, and the poll
   starts.
2. The relationship closes.
3. The poll fetches envelope 1 and `engine.process` commits it.
4. The poll's outcome reaches `polled`, which begins the next round; the
   liveness check answers Retired and the machine stops before the round
   that would have acknowledged envelope 1.
5. No fetcher ever starts again for a queue that is not live, so the
   mailbox keeps envelope 1 until its retention ends.

The current code checks liveness in `after_ack` (`fetcher.gleam:269`),
after the round's acknowledgements, and the fetch manager's `reconcile`
also asks `engine.draining_inboxes` (`fetch_manager.gleam:174`) for retired
queues with unacknowledged rows. Both halves are needed:

- `FetcherMutNoDrain` keeps ack-first but drops draining. TLC still
  strands a commit in eight states, with no fault: the round's liveness
  check reads Live, the relationship closes just after it, the poll commits
  envelope 1, and the daemon crashes before the next round. (An engine
  error at the check has the same effect, since `liveness` treats it as
  Live.) After
  the restart the queue is not live, so nothing acknowledges envelope 1.
- `FetcherMutDrainOnly` keeps draining but checks liveness first. The
  draining fetcher stops at its own first liveness check, before
  acknowledging, and the fetch manager starts it again: a loop that never
  acknowledges, which TLC reports as an `AllAcked` violation whose lasso
  returns to the fetch manager's step.

With both, `Fetcher.cfg` holds every invariant and `AllAcked`.

## Model to code

Each step of the PlusCal carries a comment naming the Gleam function it
mirrors, with its line. The tables below give the same map, against main at
`48bdacb`.

### `Scheduler.tla`

| Model step | Code |
|---|---|
| `Handle`, Tick | the Tick arm of `handle` (`scheduler.gleam:412`): `release_held` (`scheduler.gleam:541`), `retransmit_due` (`scheduler.gleam:423`), then `dispatch` |
| `Handle`, Nudge | the Nudge arm of `handle` (`scheduler.gleam:411`) |
| `Handle`, Finished | the `Finished` arm (`scheduler.gleam:413`), for the `Finished` an expired row is sent (`scheduler.gleam:475`) |
| `Handle`, outcome with an attempt | `settle` (`scheduler.gleam:624`), `settlement` (`scheduler.gleam:655`), `conclude` (`scheduler.gleam:680`), `finish` (`scheduler.gleam:722`) |
| `Handle`, outcome NeverStarted | in `conclude`, the `Unattempted` arm (`scheduler.gleam:689`): the claim is deleted whatever it is |
| `Handle`, end or lost marker | `settle`'s `AllDelivered` and `RunLost` arms (`scheduler.gleam:646`), `close` (`scheduler.gleam:703`) |
| `Handle`, restart | `supervised` (`scheduler.gleam:268`), `builder` with `continuing(Tick)` (`scheduler.gleam:287`) |
| `Dispatch` operator | `dispatch` (`scheduler.gleam:454`), reading `due_outbox` (`scheduler.gleam:459`), and `start_batch` (`scheduler.gleam:490`) |
| `Finish` macro | `finish` (`scheduler.gleam:722`), whose `Held` insert is at `scheduler.gleam:753`; `record_send` (`engine.gleam:1691`), `answer` (`engine.gleam:548`) |
| `Run`, complete | `send_row` (`scheduler.gleam:557`) and `classify` (`scheduler.gleam:338`); `Crashed` and `Failed` settle as Transient (`settlement`, `scheduler.gleam:655`) |
| `Run`, end | the relay's `AllDelivered` after the scope's `Done` (`start_relayed` in weft) |
| `Run`, deadline | `send_batch` (`scheduler.gleam:518`) with `weft.deadline`: running tasks are `Abandoned` |
| `Run`, early deadline | `NeverStarted`, spent from the run-fault budget |
| `Run`, lost | `RunLost`, spent from the run-fault budget |
| `Timer` | `builder`'s `actor.periodic` (`scheduler.gleam:292`) |
| `Engine` | a committed row and `nudge` (`scheduler.gleam:305`) |

### `Fetcher.tla`

| Model step | Code |
|---|---|
| `Machine` | `handle` (`fetcher.gleam:225`), every state and message pair |
| `Machine`, Begin | `begin_round` (`fetcher.gleam:257`) |
| `Machine`, Acked | `acked` (`fetcher.gleam:278`), then `after_ack` (`fetcher.gleam:269`) with `liveness` (`fetcher.gleam:368`), then `begin_poll` (`fetcher.gleam:313`) |
| `Machine`, Polled | `polled` (`fetcher.gleam:295`), which begins the next round |
| `Fail` macro | `failed` (`fetcher.gleam:319`) and its state timeout |
| `Worker`, unacked | `ack_pending` (`fetcher.gleam:380`), `unacked` (`engine.gleam:1710`) |
| `Worker`, call | `acknowledge` (`fetcher.gleam:403`), the mailbox `Ack` |
| `Worker`, mark | `mark_acked` (`engine.gleam:1725`), then `ack_pending` repeats |
| `Worker`, fetch | `fetch_batch` (`fetcher.gleam:437`) |
| `Worker`, process | `process_batch` (`fetcher.gleam:468`), `process` (`engine.gleam:1205`); a repeat's `repeat` (`engine.gleam:1263`) and a poison envelope's `attempt` (`engine.gleam:1280`) |
| `Worker`, abandon | `start_run` (`fetcher.gleam:334`) with its deadline, and `RunLost`, both read by `step_result` (`fetcher.gleam:352`) as a failed step |
| `Timer` | the state timeout armed in `failed` (`fetcher.gleam:319`) |
| `Manager` | `reconcile` (`fetch_manager.gleam:163`) and `draining_inboxes` (`engine.gleam:1646`) |

## Abstractions, and what each could hide

- **A handler is one atomic step.** The engine calls inside one scheduler
  message (`due_outbox`, `record_send`, `retransmit`) are folded into one
  step. The engine is a FIFO actor and each call touches only its own row,
  so the one other writer, a new row's commit, commutes with them. Hidden:
  an engine whose calls interleave.
- **A run's workers die with it.** A scheduler restart kills every worker
  in the same step, and `Abandoned` means the worker is gone (weft reports
  it only after the worker's exit). In Erlang the scope kills its workers
  after it sees the relay die, so for a moment an old worker can still be
  appending while the restarted scheduler dispatches the same row, and a
  request already on the wire outlives any kill. `NoDoubleSend` is
  therefore a statement about one scheduler incarnation; overlapping
  appends of one envelope rely on the mailbox answering the original
  receipt (spec §6.4), outside this model.
- **Time is the timer.** A retry becomes due at the next timer firing, the
  soonest it could in production (backoff starts at 2 s, the tick is 1 s).
  Expiry is "attempts reached `MaxAttempts`", not a wall-clock deadline.
  Hidden: anything that depends on exact durations.
- **One Tick at a time.** The timer fires only when no Tick is queued,
  which is what weft's fixed-delay heartbeat does: the next beat is armed
  after the Tick handler returns.
- **Small bounds.** Two run slots, `MaxInFlight = 2`, at most three rows,
  one or two record failures, one run fault, one restart. `due_outbox`'s
  limit (twice `MaxInFlight`) never truncates at these sizes, and a full
  slot pool skips a dispatch as an engine error would. Hidden: anything
  that needs three concurrent runs, or a row starved behind a truncated
  read.
- **Run slots are recycled** once the end marker is handled, when no claim
  or message names them. Sound because `close` removes every `Sending(s)`
  claim and the marker is the run's last message.
- **Batches are sets.** The code maps an outcome's index back to its row
  with `list.drop`; the model names the row directly.
- **Fetcher end markers are omitted.** Every arm keeps its state on
  `AllDelivered`, and a `RunLost` after an outcome needs something outside
  the run to kill a scope that has already delivered, which nothing does.
  A `RunLost` before the outcome is modelled, as a failed step.
- **The mailbox forgets an acknowledged envelope for good.** A mailbox that
  serves an acknowledged envelope again (the P model's finding,
  `docs/formal/p.md`, and ADR-010's addendum) is outside this model. The
  model does take `repeat`'s write, which marks the row unacknowledged, but
  every repeat it can reach is still unacknowledged, so the write changes
  nothing here. The fix is judged by the P model, `reack_test` and the
  simulation's restore fault class, not by this one.
- **One fetcher, one queue, one relationship.** Offers, offer expiry and
  other queues are not modelled.
- **Faults are bounded.** Every fault kind has a budget, which is what lets
  the liveness properties hold under weak fairness. A poison envelope's
  repeated `engine.process` failures end in quarantine after
  `limits.max_process_attempts`, which commits it; the budget stands for
  that bound. A store that fails every record forever, or a mailbox that
  never answers, stalls delivery, and the models say nothing about that
  case beyond the safety invariants.

## What the models say about the current code

- No interleaving within the bounds violates any scheduler property or any
  fetcher property against the current code.
- The per-run claim also guards the `NeverStarted` path, not only the
  failed-record path the comments describe: before `3035697` a run whose
  deadline beat its tasks could release a newer run's claim with no failed
  record at all (`SchedulerMutBatchOwner`, six states).
- The `Held` pacing gives exactly one start per row per clock period, not
  two, because a Tick that fires during a failing record queues behind the
  outcome being handled.
- Each half of the closed-queue fix is necessary: ack-first alone loses a
  commit across a crash, and draining alone loops without acknowledging.
- The outbox writes in `record_send` (`daemon/store.gleam:1448`) are not guarded
  by `status = 'queued'` (`MarkStored`, `MarkFailed` and `Reschedule` in
  `outbox.sql`). The claims are what keep two outcomes for one row from
  landing, so the store relies on `OneOwner`; the model writes the rows the
  same unguarded way.

## When the models must change

- `scheduler.gleam`: a change to `Claim`, `close`, `finish`,
  `release_held`, `conclude`, `dispatch`'s room or read, or the order of
  `release_held`, `retransmit_due` and `dispatch` in the Tick arm.
- `fetcher.gleam`: a change to `begin_round`, `after_ack`, `acked`,
  `polled`, the order of ack, liveness check and poll in a round, or what
  `ack_pending` reads.
- `fetch_manager.gleam`: a change to which queues get a fetcher.
- weft: a change to `start_relayed`'s promise of every outcome then exactly
  one end marker, to `Abandoned` meaning the worker has exited, or to the
  actor's fixed-delay heartbeat.
- A second writer of outbox status, which would make the unguarded writes
  above reachable from two places at once.
- Line numbers: the comments in the PlusCal and the tables above cite
  lines; `scripts/doc_check.sh` checks the tables, and the PlusCal comments
  move with them.

## Rendezvous

The spoken-code pairing of ADR-016 rests on durable state in two places:
the rendezvous mailbox's slot table, and the one row per failed
confirmation each daemon keeps. Random schedule exploration is at its
weakest on durable state across crashes, and the P model of the run
(`docs/formal/p.md`) explores the messages under an active attacker. These
two models check that durable state exhaustively within small bounds.
Both are plain TLA+, so `check.sh` does not translate them.

- `Rendezvous.tla` is the mailbox's slot table, with an honest mailbox,
  two inviters, an honest joiner holding the first inviter's code, a
  stranger who claims and sends at will, the sweep and the clock.
- `RendezvousGuess.tla` is one daemon's failure count, against a hostile
  mailbox, with a crash and the pairing registry's deadline possible at
  every step boundary.

### The guess model and what it found

**What a guess is.** A run gives the attacker a guess when the daemon
sends something whose content or existence depends on its judgement of a
candidate code:

- Against the inviter, the request that follows its check of `confirm_J`:
  `m4` on a match, the run's own close on a mismatch.
- Against the joiner, `m3` itself. `m3` carries `confirm_J`, so a mailbox
  that chose `m2` can test its candidate offline (ADR-016, second
  addendum). The mailbox has `m3`'s bytes from the `RendezvousSend`
  request, whatever it answers.

A close the registry makes for an abandoned run is not a guess, because it
follows every verdict alike.

**Properties.**

| Name | Kind | Statement |
|---|---|---|
| `GuessCounted` | invariant | A run that has ended, gave a guess and did not pair holds a failure row. A guess is never free. |
| `GuessBound` | invariant | The guesses the attacker holds from inside the window number at most `GuessLimit`, which the design configurations set to `MaxFailures`. |
| `PairedLeavesNoRow` | invariant | A run that paired holds no row, and the store holds exactly the rows the runs hold. |
| `OneStepPerIndex` | invariant | Each step of a run (`inviter_answer`, `inviter_release`, `joiner_confirm`, `joiner_receive`) runs at most once, on the first message at its index. |
| `TypeOK` | invariant | The state has the declared types. |

**What the model found, before the fix.** Run against the failure count as
first written (commit `fb315f7`), `GuessCounted` and `GuessBound` fail on
five paths. Each is kept as a recall configuration (`RecordMode =
"code"`), which `check.sh` expects to fail, so the plan records that the
model detects the shipped defect. Line numbers below are pairing.gleam
and api.gleam at `fb315f7`, before the fix.

1. **The joiner, no crash: a refused `m3` send** (`RendezvousGuessPreJoinerSend`).
   `joiner_steps` sent `m3` with `replace_error(Stalled)` (pairing.gleam,
   lines 438-439), and only `ConfirmationFailed` was recorded
   (`settle_ending`, line 465). A mailbox that keeps `m3` and answers
   `Unauthorized`, `Conflict`, or nothing until the deadline gets the guess
   free. The addendum said a joiner that *sent* `m3`; the code counted only
   one whose `m3` was *stored*. TLC's trace is six states: start, join,
   `m2`, `joiner_confirm`, `m3` sent and refused, `stalled` with no row.
2. **The joiner, no crash: an `m4` wait answered with nonsense**
   (`RendezvousGuessPreJoinerInterfere`). `unanswered` mapped `Interfered`
   to `Stalled` (line 458). After `m3` is stored, a mailbox that answers
   the `m4` fetch with a message at the wrong index, or with `Conflict`,
   gets the guess free. The trace is seven states.
3. **The inviter: a crash between close and record**
   (`RendezvousGuessPreInviterCrash`). `run_inviter` closed the slot
   (line 301) and only then called `settle_ending(ended, record_failure)`
   (line 302). The close is the request that reveals the mismatch. A crash
   or a registry restart between them leaves the guess unrecorded. The
   trace is eight states.
4. **The inviter, no crash: the registry's deadline between close and
   record** (`RendezvousGuessPreInviterAbandon`). An abandoned run ends
   `Stalled` in the registry's `settle` (line 885), `clean_up` (line 919)
   closes the slot again, and nothing records. The mailbox can choose
   where the deadline lands:
   - The registry's deadline is the slot's lifetime plus `run_slack_ms`,
     95 s.
   - `weft/poll` makes one last attempt at the run's own deadline, so the
     final `m3` fetch starts there with no wait, and its budget is still
     `call_ms`, 60 s (`effective_timeout` in mailbox_client.gleam).
   - The mailbox answers with `m3` at about deadline + 60 s; the close that
     follows reveals the verdict; and the mailbox holds the close's answer
     past deadline + 95 s.

   The model lets the deadline land at any step; this arithmetic is why
   a mailbox can make it land between the close and the record. The trace
   is nine states.
5. **Two runs at once** (`RendezvousGuessPreParallel`). The count was read
   only when a run started (`check_failures`, api.gleam line 908), so two
   runs that both started under the cap could both be guessed against:
   `GuessBound` fails with a fourth guess held. The trace is 27 states.

From code reading alone: `record_failure` discarded the engine's error
(api.gleam line 931), and that loss was accepted in a comment.

**The design that passes.** The fix reserves before the guess, refunds
only on verified success, and fails closed. It is `daemon/pairing`'s
`Ledger`, whose `reserve` and `release` `daemon/api` builds over the
engine. In the model it is `RecordMode = "reserve"`:

- **Reserve.** One engine transaction prunes the window, counts the
  endpoint's rows, refuses at `MaxFailures`, and inserts a row. A refusal
  or an engine error ends the run `Stalled` before the guess can leave.
- **The inviter** reserves when `m3` arrives, before `inviter_release`.
  On a match it gives the row back, then sends `m4`. On a mismatch, or a
  malformed `m3`, the row stays: it is the count.
- **The joiner** reserves after computing `m3` and before the first send
  attempt. It gives the row back only when `joiner_receive` opens `m4`.
  Every other ending after the reservation keeps the row: a refused send,
  `Interfered`, `Gone`, `TimedOut`, a crash.
- **`check_failures`** at the start stays, as an early refusal only.

With it, `GuessCounted`, `PairedLeavesNoRow`, `OneStepPerIndex` and
`GuessBound` with `GuessLimit = MaxFailures` hold:

- with two runs at once (`RendezvousGuess`);
- with two crashes and the registry's deadline (`RendezvousGuessFaults`);
- and with both together at a cap scaled to two (`RendezvousGuessFaultsParallel`).

The bound no longer depends on how many runs are alive, because the
reservation, not the start, is the gate.

**Mutants of the design.**

| Mutant | What it changes | Fails on | Trace |
|---|---|---|---|
| `RendezvousGuessMutSplit` | the reservation counts in one step and inserts in the next, so two runs at once both pass the count | `GuessBound` | 29 |
| `RendezvousGuessMutRefundAny` | a run that has shown its guess gives its row back whatever the verdict. The joiner returns its row after `m3` and then fails. | `GuessCounted` | 9 |
| `RendezvousGuessMutNoRefund` | the row is never given back. The inviter's honest pairing leaves its row. | `PairedLeavesNoRow` | 9 |
| `RendezvousGuessMutAnyStep` | a later message at a stepped index is stepped on again | `OneStepPerIndex` | 5 |

### The slot-table model

**Properties.**

| Name | Kind | Statement | Code |
|---|---|---|---|
| `FirstClaimStands` | invariant | A stored slot stays bound to the first party that claimed it, and no request is ever served to a party of neither side. | `claim_rendezvous` (`mailbox/service.gleam:1231`), `repeat_claim` (`mailbox/service.gleam:1308`), the `IS NULL` guard of `ClaimRendezvous`, `find_side` (`mailbox/service.gleam:1500`) |
| `PlateUnique` | invariant | No two stored slots share a nameplate, so no two live ones do. | the purge at the top of `place_rendezvous` (`mailbox/service.gleam:1054`), `draw_nameplate` (`mailbox/service.gleam:1177`) with `nameplate_taken` (`mailbox/service.gleam:1207`), and the schema's `UNIQUE` |
| `LiveCap` | invariant | At most `Cap` slots are live. | `admit_rendezvous` (`mailbox/service.gleam:1113`) and `max_live_rendezvous` (`core/limits.gleam:209`) |
| `NoUseAfterExpiry` | invariant | No claim, send, fetch or close is served on a slot past its expiry, whether or not the sweep has run. | `RendezvousById` and `RendezvousByNameplate`, which filter on `expires_at >= now`, behind `find_side` and `claim_rendezvous` |
| `MessagesStayInSlot` | invariant | No fetch returns a message filed in another generation of the slot under that identifier. | `ON DELETE CASCADE` on `rendezvous_messages`, with `PRAGMA foreign_keys=ON` (`mailbox/store.gleam:406`) |
| `RunsEnd` | liveness | With the inviters, the joiner and the clock weakly fair, every run ends, paired or not. | every wait's `Gone` (`fetch_once`, `judge_send`) and the slot's expiry |
| `TypeOK` | invariant | The state has the declared types. | |

**What is modelled.**

- Each mailbox request is one atomic step. The storage coordinator is
  the one writer, and each request is one SQLite transaction
  (`mailbox/coordinator`).
- An open purges expired slots, refuses an identifier a live slot holds,
  checks the cap, draws a nameplate no stored slot holds, and inserts.
- A claim binds an unclaimed visible slot and shortens its life; a
  claimed slot answers its own claimant again and refuses everyone else.
- A send files the first body at an index and refuses a different one.
- A close deletes the slot, and so does the sweep of expired slots.
- Each open is a generation with its own opener capabilities. A message
  is its generation and its sender.
- The inviters run `inviter_steps`' use of the slot, and their closes may
  be lost. The joiner is read the first inviter's nameplate and claims
  whatever visible slot holds it then, which after an expiry and a redraw
  is the other inviter's slot, as in the code. The stranger claims any
  nameplate and sends, fetches and closes on whatever it is bound to.

**Mutants.** Each removes one guard.

| Mutant | What it removes | Fails on | Trace |
|---|---|---|---|
| `RendezvousMutReplace` | the `IS NULL` guard: a later claim rebinds a claimed slot. The stranger rebinds the joiner's slot. | `FirstClaimStands` | 5 |
| `RendezvousMutUnchecked` | the free-nameplate draw and the `UNIQUE` index | `PlateUnique` | 3 |
| `RendezvousMutNoCap` | the live-slot cap | `LiveCap` | 3 |
| `RendezvousMutNoExpiry` | the `expires_at` filter on reads. The stranger sends on its claimed slot after it expired and before the sweep. | `NoUseAfterExpiry` | 6 |
| `RendezvousMutOrphan` | the cascade. The stranger claims the first slot under identifier `a`, files `m1` and closes it; the second inviter opens `a` again, draws the same nameplate, and reads the stranger's old `m1` as its own. | `MessagesStayInSlot` | 7 |
| `RendezvousMutGoneRetry` | a wait that finds the slot gone waits on | `RunsEnd` (liveness) | 10 to 15 |

Reachability was checked separately, with throwaway invariants that TLC
had to violate (not committed), in the `Rendezvous` configuration:

- an honest pairing reaches the inviter's `linger`;
- an identifier is opened twice;
- a nameplate is drawn twice;
- the joiner binds to the second inviter's slot;
- the stranger claims first;
- a claimed slot expires before the sweep.

### Configurations and results

There are 21 rendezvous configurations: 6 of the design, 5 recalls of the
failure count before the fix, and 10 mutants. The pass configurations
below were run with `TLC_WORKERS=2`, and their state counts are exact and
repeat from run to run.

| Configuration | What it checks | Distinct states | Depth | Time |
|---|---|---|---|---|
| `Rendezvous` | every slot-table invariant, one live slot allowed | 253961 | 27 | 9 s |
| `RendezvousPlates` | every slot-table invariant, two live slots allowed | 689577 | 27 | 18 s |
| `RendezvousLive` | `RunsEnd` | 253961 | 27 | 31 s |
| `RendezvousGuess` | every guess invariant, two runs at once, `GuessLimit = MaxFailures = 3` | 3933868 | 36 | 1 min 26 s |
| `RendezvousGuessFaults` | every guess invariant, one run at a time, two crashes and the registry deadline | 4993203 | 38 | 1 min 33 s |
| `RendezvousGuessFaultsParallel` | every guess invariant, two runs at once, a crash and the registry deadline, cap 2 | 670554 | 29 | 13 s |

TLC's own lines, from `check.sh`'s run:

```
ok   Rendezvous                         expect=pass               got=pass               distinct=253961 depth=27 time=09s
ok   RendezvousPlates                   expect=pass               got=pass               distinct=689577 depth=27 time=18s
ok   RendezvousLive                     expect=pass               got=pass               distinct=253961 depth=27 time=31s
ok   RendezvousMutReplace               expect=FirstClaimStands   got=FirstClaimStands   distinct=107 depth=5 trace=5 time=00s
ok   RendezvousMutUnchecked             expect=PlateUnique        got=PlateUnique        distinct=15 depth=3 trace=3 time=00s
ok   RendezvousMutNoCap                 expect=LiveCap            got=LiveCap            distinct=14 depth=3 trace=3 time=00s
ok   RendezvousMutNoExpiry              expect=NoUseAfterExpiry   got=NoUseAfterExpiry   distinct=625 depth=6 trace=6 time=00s
ok   RendezvousMutOrphan                expect=MessagesStayInSlot got=MessagesStayInSlot distinct=1392 depth=7 trace=7 time=01s
ok   RendezvousMutGoneRetry             expect=liveness           got=liveness           distinct=15112 depth=11 trace=10 time=03s
ok   RendezvousGuess                    expect=pass               got=pass               distinct=3933868 depth=36 time=01min 26s
ok   RendezvousGuessFaults              expect=pass               got=pass               distinct=4993203 depth=38 time=01min 33s
ok   RendezvousGuessFaultsParallel      expect=pass               got=pass               distinct=670554 depth=29 time=13s
ok   RendezvousGuessPreJoinerSend       expect=GuessCounted       got=GuessCounted       distinct=32 depth=7 trace=6 time=00s
ok   RendezvousGuessPreJoinerInterfere  expect=GuessCounted       got=GuessCounted       distinct=35 depth=8 trace=7 time=00s
ok   RendezvousGuessPreInviterCrash     expect=GuessCounted       got=GuessCounted       distinct=55 depth=9 trace=8 time=00s
ok   RendezvousGuessPreInviterAbandon   expect=GuessCounted       got=GuessCounted       distinct=52 depth=9 trace=9 time=00s
ok   RendezvousGuessPreParallel         expect=GuessBound         got=GuessBound         distinct=169906 depth=27 trace=27 time=04s
ok   RendezvousGuessMutSplit            expect=GuessBound         got=GuessBound         distinct=2537550 depth=29 trace=29 time=35s
ok   RendezvousGuessMutRefundAny        expect=GuessCounted       got=GuessCounted       distinct=140 depth=10 trace=9 time=00s
ok   RendezvousGuessMutNoRefund         expect=PairedLeavesNoRow  got=PairedLeavesNoRow  distinct=91 depth=9 trace=9 time=00s
ok   RendezvousGuessMutAnyStep          expect=OneStepPerIndex    got=OneStepPerIndex    distinct=37 depth=6 trace=5 time=00s
```

### Abstractions, and what each could hide

- **The clock is ticks.** A slot lives `Lifetime = 2` ticks and
  `Claimed = 1` after a claim; the window is 2 ticks over a horizon of 3.
  Only order and expiry are modelled, not durations. The registry
  deadline's arithmetic (finding 4) is argued above, not modelled: the
  model lets the deadline land anywhere.
- **The guess model's mailbox is wholly hostile, and the slot model's is
  honest.** The first never consults a slot table; the second gives the
  stranger no power over the mailbox. Neither carries message contents
  beyond index, sender and generation, and neither carries cryptography.
- **A verdict is a nondeterministic choice.** Whether a candidate code
  is right is not modelled, only that the daemon judged one.
- **Small bounds.** At most four runs and two at once in the guess model,
  with one or two crashes and one abandonment. Two inviters, one joiner,
  one stranger, two identifiers and two nameplates in the slot model,
  with `Cap` of one (which makes the cap bind) or two (which lets two
  slots hold nameplates at once). The grant's own cap of four
  (`max_grant_rendezvous`) has the same shape as the mailbox's and is not
  modelled.
- **An ended run keeps only what the properties read.** Its role and
  steps are dropped, so histories that differ only there are one state.
- **After the clock stops the slot model may stutter.** Every slot has
  expired by then, so a run that has not ended is one whose wait does not
  end, which TLC reports against `RunsEnd`.

### When the rendezvous models must change

- `daemon/pairing`: where `Ledger.reserve` and `Ledger.release` sit in
  either driver, which endings keep the row, or the order of
  `inviter_release`, the release and the `m4` send.
- `daemon/api` or the engine: the reservation's transaction, if it stops
  pruning, counting and inserting atomically, or `check_failures` becoming
  the only gate again.
- `mailbox/service`: `place_rendezvous`'s purge and order of checks,
  `draw_nameplate`, `claim_rendezvous` and `bind_claimant`, `find_side`,
  or `close_rendezvous`.
- `sql/003_rendezvous.sql` and `rendezvous.sql`: the `UNIQUE` index,
  the cascade, the `IS NULL` guard, or a read that drops its
  `expires_at` filter.
