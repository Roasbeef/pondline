# TLA+ models of the scheduler, the fetcher, the rendezvous and named intros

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

Another two cover the named intro endpoints of ADR-017: the named party's
receive, approve and redeem steps, and how the mailbox admits requests.
Both hold their design properties. They also show three stronger rules that
the current code does not keep. Two of them need a requester that builds
its own requests (see [Named intro endpoints](#named-intro-endpoints)).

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
invariant, action property or on liveness, and anything else (an
unexpected violation, a deadlock, a TLC error) exits non-zero. The header
of `check.sh` lists the Intro rows that differ from this: code and
assumptions that must fail, and two mutants that must pass. Each line it prints gives the
distinct states, the search depth and, for a violation, the length of
TLC's trace. `TLA2TOOLS` names the jar (default
`~/tools/tla2tools.jar`) and `TLC_WORKERS` the worker count. The scheduler
and fetcher figures below were first taken with TLC 2.19 on Java 1.8; the
rendezvous figures, and the last full run (exit 0, 27 min 44 s), with a
2026.11 build of TLC on Java 21, where `Scheduler` alone took 19 minutes.
The Intro figures are from TLC 2.19 on Java 1.8 (see their own section).
TLC's working files go to a temporary directory the script removes. A
violation writes no `*_TTrace_*` file. Newer TLC needs
`-noGenerateSpecTE` for that. TLC 2.19 refuses the option and writes none
unless asked, so the script tries the option first and leaves it out if it
is refused. A run leaves nothing behind in `formal/tla/` except the
translation.

The script also compares TLC's exit code with its output. A pass needs
exit code 0, the line that says the search finished, and no states left to
explore. A violation needs 12 or 13. A killed TLC was tried once, and the
script reported `error(exit=137)` and exited 1. A configuration name that
is not in the plan is refused with exit code 2, because running nothing
would look like a pass.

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
| `Finish` macro | `finish` (`scheduler.gleam:722`), whose `Held` insert is at `scheduler.gleam:753`; `record_send` (`engine.gleam:1795`), `answer` (`engine.gleam:648`) |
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
| `Worker`, unacked | `ack_pending` (`fetcher.gleam:380`), `unacked` (`engine.gleam:1814`) |
| `Worker`, call | `acknowledge` (`fetcher.gleam:403`), the mailbox `Ack` |
| `Worker`, mark | `mark_acked` (`engine.gleam:1829`), then `ack_pending` repeats |
| `Worker`, fetch | `fetch_batch` (`fetcher.gleam:437`) |
| `Worker`, process | `process_batch` (`fetcher.gleam:468`), `process` (`engine.gleam:1309`); a repeat's `repeat` (`engine.gleam:1367`) and a poison envelope's `attempt` (`engine.gleam:1384`) |
| `Worker`, abandon | `start_run` (`fetcher.gleam:334`) with its deadline, and `RunLost`, both read by `step_result` (`fetcher.gleam:352`) as a failed step |
| `Timer` | the state timeout armed in `failed` (`fetcher.gleam:319`) |
| `Manager` | `reconcile` (`fetch_manager.gleam:163`) and `draining_inboxes` (`engine.gleam:1750`) |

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
- The outbox writes in `record_send` (`daemon/store.gleam:1559`) are not guarded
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

## Named intro endpoints

ADR-017 lets a stranger ask for pairing through a published name. Two
specs check its durable state, where the order of steps across crashes and
clock changes decides what is safe. Both are plain TLA+, so `check.sh` does
not translate them. Nothing in the code links the two, so there is no
combined model. Between them is the intro mailbox, and `IntroRequest.tla`
lets it serve any copy at any time.

- `IntroRequest.tla` is the named party: receiving, approving, redeeming
  and deleting requests (`daemon/intro_fetcher`, `daemon/engine`,
  `daemon/store`, `daemon/redeemer`).
- `IntroAdmission.tla` is the mailbox: the proof of work, the rows that
  remember spent proofs, the time floor, the limits and the answers to
  retries (`mailbox/service`, `mailbox/store`, `mailbox/postage`).

### What the intro models found

The mailbox model found no violation of its properties. Its recall of the
mailbox without the stored time floor, `IntroAdmissionPreNoFloor`, finds
the bug that ADR-017 records. A request is admitted at time 1, the clock
jumps to 6, a sweep deletes its row, the clock is set back to 1, and the
same proof admits the request again.

The named party model found one bug, which is fixed, and two stronger
rules that the code still does not keep. Each of those two has a
configuration of the current code that must fail. A custom requester can
cause the bug and the first of the two on purpose.

1. **Fixed: a contact could be made after the sealed deadline.**
   `join_intro` called `relationship.join`, which compares the clock only
   with the invitation's own `expires_at`. Nothing compared it with the
   deadline sealed beside the ticket, which the operator sees and
   `approve_intro` checks. The code's requester uses one value for both
   (`store.start_intro_send`). A custom requester can seal a short deadline
   around a ticket for an invitation that expires later. In the trace, the
   request is approved in time and the invitation fetched, the clock passes
   the sealed deadline, and the contact is still made. An unreachable
   mailbox could delay an attempt in the same way.
   `engine.join_in_time` now checks the sealed deadline in the job that
   makes the contact, after the lookup for an existing one. A daemon test,
   `no_contact_is_made_after_the_sealed_deadline_test`, failed before the
   fix. `IntroRequestLateInvite` was the failing configuration, and now
   passes with every property. `IntroRequestMutLateContact` removes the
   check and must fail on `ContactBeforeDeadline`.
2. **A copy that was settled as a repeat can be stored as new**
   (`IntroRequestSealsRepeat`, `NoRepeatReaccept`). One ticket can be
   sealed twice with different deadlines. `engine.file_intro` settles a
   second copy whose deadline is not timely, but calls `keep_longer` only
   for a timely one. In the trace, a copy with deadline 1 is stored. A copy
   with deadline 3 is too far ahead, so it is settled and its deadline is
   not kept. The clock moves forward to 3 and the sweep deletes the row
   with a floor of 1. The second copy is then served again and stored as a
   new request. The clock is never set back. `keep_until`
   covers only the copies that were timely when they arrived. It must not
   cover the others: a stranger chooses the deadline, and one far in the
   future would keep the row and then raise the floor over every later
   request. A requester
   can also send its second copy for the first time after the deletion,
   which no deduplication can stop, so this gap adds little. `NoReaccept`
   holds: a copy that was stored, or recognised while timely, is never
   stored again.
3. **`GetBlob` can start after its request ended, while attempts overlap**
   (`IntroRequestOverlapStrict`, `GetBlobWhileApproved`). When the redeemer
   restarts, its old attempts are killed through a chain of linked
   processes, and the supervisor waits for none of them. In the trace, an
   old attempt is waiting for its mailbox's answer. The new redeemer starts
   an attempt, whose request for the ticket reaches the engine first. The
   old attempt's result then ends the request, and the new attempt writes
   `GetBlob`. The old attempt must run during the short time between the
   restart and its own kill. The model shows that the order is possible,
   and says nothing about how likely it is. Nothing was measured. The cost
   is one extra read from the requester's mailbox. `GetBlobAfterApproval`
   and `OneContact` hold under every overlap, and `GetBlobWhileApproved`
   holds when a restart ends the old attempts before the new ones start.

### The named party

**What is modelled.** Each request to the engine is one step, because the
engine is one actor and each of its jobs commits at most one transaction.
A crash therefore falls between jobs. The attempts' own requests to the
engine are different. They wait in a first-in, first-out queue, and so can
run after their caller has given up or died. A redemption attempt is at
least four steps: ask for the ticket, write `GetBlob`, get an answer and
report it to the engine, and have the engine commit it.

| Model action | Code |
|---|---|
| `Serve`, `Fetch` | a request at the intro mailbox; `run_round` and `fetch_batch` in `daemon/intro_fetcher` |
| `Take`, `TakeUnanswered` | `take_each`; `engine.receive_intro`, `file_intro`, `keep_longer`, `store_intro`; `intro.is_timely` |
| `StopRound`, `StopRemoved`, `SendAck`, `LoseRound` | `take_batch`, `acknowledge`, `finish_round` |
| `Approve`, `Decline`, `Remove` | `engine.approve_intro`, `decline_intro`, `remove_name`; `intro_request.transition`; `store.update_intro_names` |
| `Sweep` | `store.sweep_intro_requests` |
| `HandAccept`, `CloseContact` | `engine.accept`; `RelationshipByInvitation` ignoring closed contacts |
| `Start`, `GetBlob`, `Report` | `redeemer.dispatch`, `due`, `attempt`, `fetch`; `redemption.trouble` |
| `Engine` | `engine.intro_ticket`, `redeem_intro`, `redeem_approved`, `join_in_time`, `join_intro`, `settle_trouble`; `intro.judge`; the store's `IntroRedeemed` change |
| `EngineFails`, `GiveUp` | a store error; an engine request that timed out, or a run that `redeemer.settle` reads as failed |
| `Crash`, `RestartRedeemer`, `RestartEngine` | the daemon stopping; `rest_for_one` in `daemon/node`; `weft.start_relayed` |
| `Tick`, `SetClock` | the wall clock, which moves by any amount in either direction |

**Properties.** "Committed" means that the change is in the model's durable
state. "Action" is a rule about a single step, `[][...]_vars`, which TLC
checks on every transition.

| Name | Kind | Statement |
|---|---|---|
| `GetBlobWhileApproved` | action | A `GetBlob` starts only for the request whose ticket it read, while that request's committed state is `approved`. Checked where a restart ends the old attempts at once. |
| `GetBlobAfterApproval` | action | A `GetBlob` starts only for a request whose approval has committed. With `OnlyOutcomeEnds`, the request was never declined and never expired. |
| `ApprovedByChoice` | invariant | A request is approved only by its operator, or by the policy of its unstaffed name. |
| `ApprovedInTime` | action | A request becomes `approved`, by either route, only while the clock is at or before its sealed deadline. |
| `ContactWithRedeemed` | action | Redeeming makes a contact only from `approved`, and that commit sets `redeemed`. A commit that sets `redeemed` leaves an open contact from that invitation. With `ApprovedByChoice`, redeeming makes no contact without an approval. |
| `OneContact` | invariant | Redeeming a request makes at most one contact. |
| `OneOpenContact` | invariant | An invitation has at most one open contact, including one accepted by hand. |
| `ContactBeforeExpiry` | action | Redeeming makes a contact only while the clock is at or before the invitation's own `expires_at`. |
| `ContactBeforeDeadline` | action | The same for the sealed deadline, whichever of the two comes first. |
| `OnlyOutcomeEnds` | action | An `approved` request changes only to `redeemed` or `failed`. |
| `FailedForCause` | action | An approved request fails only from an attempt's result. A `Doubtful` result needs the clock to be past the sealed deadline, and an `Unreached` one past that deadline by another window. An invitation that has expired counts as `Doubtful`. `Final` has no such limit. |
| `FinishedStays` | action | A finished request never changes state. It can only be deleted. |
| `AckOnlySettled` | invariant | An Ack is sent only for a copy that was stored or recognised, or was dropped on purpose because it does not open or was not timely. |
| `NoReaccept` | action | A copy that was stored, or recognised while timely, is never stored again, whatever the clock does. |
| `DeletedCovered` | invariant | The floor, or a held row's `keep_until`, covers every such copy. |
| `FloorRises` | action | The floor never goes down. |
| `PendingBound` | invariant | At most `MaxPending` requests are pending. |
| `NoPendingRemoved` | invariant | A removed name has no pending request. |
| `ApprovedEnds` | liveness | Every approved request eventually stops being `approved`. |
| `TypeOK` | invariant | The state has the declared types. |

**What `ApprovedEnds` assumes.** Each assumption below is either weak
fairness or the finite `Budget`:

- The redeemer keeps starting due attempts, each attempt eventually
  reports a result, and the engine keeps running its jobs. An orphan
  attempt that was killed eventually stops.
- The clock keeps moving forward until it has passed every deadline by more
  than `Grace`. `Budget` covers all of the clock's set-backs, restarts,
  store errors, lost fetch rounds and answers, and attempts that end with
  no result. The configuration allows two in all.
- Nothing is assumed of the requester, its mailbox, the operator, the
  fetcher or the sweep.

Two configurations each remove one assumption and must fail.
`IntroRequestLiveNoTick` has no fairness for the clock.
`IntroRequestLiveNoBudget` has no limit on faults and set-backs, and its
fairness does not prevent them. No state constraint or symmetry set is used
in any Intro configuration. The clock stops at `MaxTime`, but in
`IntroRequestLive` every result ends the request by then, so the stop
cannot turn a request that never ends into a pass.

### The mailbox

**What is modelled.** Each action is one transaction by the one writer. A
crash can only lose an answer, and then the sender retries the same bytes.
A retry of a known request changes nothing, so lost answers need no state
of their own. A queue that is deleted and created again, and a restored
backup, are left out, because ADR-017 accepts both.

| Model action | Code |
|---|---|
| `Admit` | `service.intro_append`, `file_request`, `known_request`, `admit_request`, `has_room`, `store_request`; `store.purge_intro_admissions`; `postage.admits` |
| `Retry` | `service.replay` |
| `Ack` | `service.ack_envelopes`, `store.remove_envelope` |
| `Sweep` | `store.sweep`, `purge_before` |
| `Tick`, `SetClock` | the clock, and a `now` read before waiting for the writer |

Challenge rotation is `Accepted`: the proofs for the epoch of intro time
and for the one before it, as `postage.accepted_epochs` gives them. A proof
is a request and an epoch, because its hash includes the digest of the
request's bytes.

**Properties.**

| Name | Kind | Statement |
|---|---|---|
| `SpentOnce` | invariant | A proof admits at most one append, whatever the clock does and whatever is deleted. |
| `HourlyCount` | invariant | At every intro time the mailbox can still read, at most `MaxHourly` admissions were made less than a `Window` before it or at any time after it. Admissions whose rows were deleted count too. |
| `HourlyWindow` | invariant | No `Window` of consecutive intro time holds more than `MaxHourly` admissions. |
| `PendingAtAppend` | action | Each append leaves at most `MaxPending` envelopes whose deadline has not passed by the clock that it read. |
| `StoredBound` | invariant | The queue's byte capacity always limits how many envelopes are stored. |
| `SlotStoresRequest` | action | A slot is used only in a step that stores a request, so a retry of a known request never takes one. |
| `ReceiptStable` | invariant | Every record that can answer a retry has the deadline of the first receipt. |
| `StoredStays` | invariant | An admitted request stays until it is acknowledged or a sweep finds it expired. |
| `NoEarlyReadmit` | action | The same bytes, acknowledged or not, are admitted again only after two things. A sweep by a clock past the first deadline deleted the envelope or its tombstone, and intro time reached a full `Window` after the first admission. `SpentOnce` means this also takes a new proof. |
| `FloorRises`, `FloorFromRow` | action, invariant | The floor never goes down. If it is not zero, it is exactly one `Window` after some admission. |
| `TypeOK` | invariant | The state has the declared types. |

**What the limits mean when the clock moves back.** Intro time is the
later of the clock and the floor, and the hourly limit applies to it.
Admissions made while the clock was ahead still count when it is set back,
until intro time reaches a `Window` after them. That can close the queue
(`IntroAdmissionReachRateFullAhead`). It is not a limit on real seconds. A
jump ahead moves earlier admissions out of the window at once, so more
than `MaxHourly` can be admitted in one real hour
(`IntroAdmissionReachOverInRealTime`). ADR-017 states both.

The pending limit uses the clock alone, and only at each append. If the
clock goes back, envelopes that had expired but were not swept are pending
again, so more than `MaxPending` can be pending
(`IntroAdmissionReachOverPending`). The capacity still applies.

A jump ahead also allows `IntroAdmissionReachReadmittedInTime`. A request
is admitted and acknowledged. A sweep by a clock that is ahead deletes its
tombstone and its row. The clock is then set back, and a new proof admits
the same bytes again before their first deadline by the corrected clock.

### Intro bounds

Time is in small whole units. What matters in the code is the order of
times, and which side of a limit a time is on. The model keeps these.

**`IntroRequest.tla`.** Time runs from 0 to 5, or to 3 with two requests.

- **`Ahead` = 2 and `Grace` = 1.** The code's are 25 and 24 hours. `Ahead`
  stays the longer. A deadline of 3 is too early at 0, timely from 1 to 3
  and past at 4, and its `Unreached` limit is past at 5. With two requests,
  the shorter range still lets both deadlines (1 and 2) pass. Only the
  first request's `Unreached` limit passes, but the other configurations
  reach that limit.
- **Two attempt slots,** which is the fewest that can overlap. Three
  overlapping attempts are not covered. Configurations about a single
  request's rows, such as `Junk`, `Two` and `Seals`, have one slot.
- **`MaxJobs` = 3, or 2 with one slot.** This lets a request whose sender
  has gone wait beside each current attempt's request. It limits only how
  many of these requests wait at once. Other requests to the engine take
  effect as one step and never wait.
- **One request,** two for the pending limit of 1, or one locator with two
  seals (deadlines 1 and 3). With two seals, the earlier deadline can pass
  while the other is still too early. Each copy can be stored at most once,
  so `Gens`, which allows one more insert than there are copies, never
  limits the design.
- **`Budget`** is unlimited in every safety configuration, so crashes,
  losses and set-backs have no limit. `Live` allows two.

**`IntroAdmission.tla`.** Time runs from 0 to 12 in `IntroAdmission`, to
10 in `Pending` and `Stored`, and to 7 in `Three`, which has three
requests and the others two.

- **`EpochLen` = 2 and `Window` = 5** (1 and 3 with three requests). Like
  the code, each window is longer than two epochs. Every run can jump past
  a whole window and be set back, and all of them can cross two windows.
- **Deadlines 3 and 10 with `Retain` = 8, or 3 and 8 with `Retain` = 6 in
  `Pending` and `Stored`.** From time 0 the first passes before a row
  leaves the window. The second can outlast a row, and can also pass. This reaches each
  order in which the envelope, tombstone and row can be deleted. With three
  requests there is one deadline, 7, which never passes. That run checks
  only the sliding count, with a limit above 1.
- **Limits of 1 to 3.** Each limit is sometimes the only reason for a
  refusal, as the reachability checks show. Their order in the code (60
  hourly, 256 pending and 16384 stored) is not kept.
- **Nothing limits the number of admissions** except that each proof
  admits once. `SlotBound` is above that number, so only a mutant could
  reach it.

### Intro configurations and results

There are 92 Intro configurations: 13 of the design, 2 of rules that
the current code does not keep, 2 liveness checks without an assumption, 1
recall, 47 mutants and 27 reachability checks. The figures are from
one full run of `check.sh` with `TLC_WORKERS=4`, TLC 2.19 and Java 1.8 with
an 8 GB heap. The design configurations finished their search, so their
state counts are exact. With several workers the depth can differ by one
between runs. A violation stops the search early, so its counts
and sometimes its trace length change from run to run. Only its trace is
given.

| Configuration | What it checks | Distinct states | Depth | Time |
|---|---|---|---|---|
| `IntroRequest` | one request, staffed, both attempt slots; every property, and a restart ends old attempts at once | 23490 | 23 | 3 s |
| `IntroRequestOverlap` | as above, but old attempts run on after a restart; everything except `GetBlobWhileApproved` | 729018 | 30 | 20 s |
| `IntroRequestAuto` | an unstaffed name, a ticket also accepted by hand, and overlaps; everything except `GetBlobWhileApproved` | 1350780 | 29 | 37 s |
| `IntroRequestJunk` | one request and a copy that never opens; every property | 121008 | 27 | 5 s |
| `IntroRequestTwo` | two requests and one pending place; every property | 3405380 | 37 | 1 min 45 s |
| `IntroRequestSeals` | one ticket sealed twice; every property | 1632222 | 34 | 39 s |
| `IntroRequestLateInvite` | an invitation that expires after the sealed deadline; every property | 23490 | 23 | 3 s |
| `IntroRequestEarlyInvite` | an invitation that expires before it; every property | 23490 | 23 | 3 s |
| `IntroRequestLive` | `ApprovedEnds`, with overlaps and two faults or set-backs | 416769 | 29 | 37 s |
| `IntroAdmission` | two requests, an hourly limit of 1; every property | 104637 | 15 | 7 s |
| `IntroAdmissionThree` | three requests, an hourly limit of 2; every property | 211688 | 12 | 8 s |
| `IntroAdmissionPending` | two requests and one pending place; every property | 929159 | 21 | 33 s |
| `IntroAdmissionStored` | two requests, one pending place and capacity for one; every property | 910459 | 21 | 33 s |

**The current code, the recall and the removed assumptions.**

| Configuration | What it shows | Fails on | Trace |
|---|---|---|---|
| `IntroRequestSealsRepeat` | finding 2, in the current code | `NoRepeatReaccept` | 11 |
| `IntroRequestOverlapStrict` | finding 3, in the current code | `GetBlobWhileApproved` | 14 |
| `IntroAdmissionPreNoFloor` | the recall: no stored time floor, the bug that ADR-017 records | `SpentOnce` | 6 |
| `IntroRequestLiveNoTick` | liveness without a clock that must move forward | liveness (`ApprovedEnds`) | 12 |
| `IntroRequestLiveNoBudget` | liveness without a limit on faults and set-backs | liveness (`ApprovedEnds`) | 15 |

**Mutants.** Each changes one rule, except `IntroRequestMutRedeemAny`, which
breaks two guards. Each configuration checks only the property it names.

| Mutant | What it changes | Fails on | Trace |
|---|---|---|---|
| `IntroRequestMutTicketAny` | the ticket is given for a pending request | `GetBlobAfterApproval` | 7 |
| `IntroRequestMutAutoStaffed` | a staffed name approves by itself | `ApprovedByChoice` | 4 |
| `IntroRequestMutLateApprove` | approving does not check the deadline | `ApprovedInTime` | 6 |
| `IntroRequestMutSplitRedeem` | the contact and `redeemed` are separate commits, and only the first happens | `ContactWithRedeemed` | 10 |
| `IntroRequestMutRedeemAny` | a pending request gives its ticket and can be redeemed, which breaks two guards | `ContactWithRedeemed` | 9 |
| `IntroRequestMutRedeemAgain` | a redeemed request can be redeemed again | `OneContact` | 17 |
| `IntroRequestMutNoContactLookup` | redeeming does not look for an open contact | `OneOpenContact` | 11 |
| `IntroRequestMutLateJoin` | the join does not check the invitation's expiry, with an invitation that expires before the sealed deadline | `ContactBeforeExpiry` | 10 |
| `IntroRequestMutLateContact` | no check of the sealed deadline, with an invitation that expires later | `ContactBeforeDeadline` | 11 |
| `IntroRequestMutTickApproved` | the sweep expires approved requests | `OnlyOutcomeEnds` | 7 |
| `IntroRequestMutDeclineApproved` | an approved request can be declined | `OnlyOutcomeEnds` | 6 |
| `IntroRequestMutRemoveApproved` | removing a name declines its approved requests | `OnlyOutcomeEnds` | 6 |
| `IntroRequestMutJudgeEarly` | `Doubtful` ends a request before its deadline | `FailedForCause` | 10 |
| `IntroRequestMutUnreachedEarly` | `Unreached` ends a request at once | `FailedForCause` | 9 |
| `IntroRequestMutForgetRepeat` | a repeat is stored as new over its held row | `FinishedStays` | 7 |
| `IntroRequestMutAckFirst` | a batch is acknowledged before it is committed | `AckOnlySettled` | 4 |
| `IntroRequestMutAckRemoved` | a batch is acknowledged after its name was removed | `AckOnlySettled` | 6 |
| `IntroRequestMutNoFloor` | the floor is not checked | `NoReaccept` | 9 |
| `IntroRequestMutNoKeepLonger` | a later timely copy does not extend what the row keeps | `NoReaccept` | 11 |
| `IntroRequestMutDeleteOnly` | rows are deleted without raising the floor | `DeletedCovered` | 6 |
| `IntroRequestMutSetFloor` | the floor is set to the newest deleted deadline and not raised to it | `FloorRises` | 14 |
| `IntroRequestMutNoRoomCheck` | the pending limit is not checked | `PendingBound` | 6 |
| `IntroRequestMutStoreRemoved` | a removed name still stores requests | `NoPendingRemoved` | 5 |
| `IntroRequestMutRemoveOnly` | removing a name does not decline its pending requests | `NoPendingRemoved` | 5 |
| `IntroRequestMutParallel` | one redeemer runs two attempts for one request | `GetBlobWhileApproved` | 13 |
| `IntroRequestMutNeverOver` | `Unreached` never ends a request | liveness (`ApprovedEnds`) | 16 |
| `IntroAdmissionMutSweepKeepsFloor` | the sweep deletes rows without raising the floor | `SpentOnce` | 6 |
| `IntroAdmissionMutAppendKeepsFloor` | an append deletes rows without raising the floor | `SpentOnce` | 7 |
| `IntroAdmissionMutFloorInMemory` | a crash loses the floor | `FloorRises` | 5 |
| `IntroAdmissionMutFloorInMemorySpent` | the same mutant, against the spent proofs | `SpentOnce` | 7 |
| `IntroAdmissionMutFloorToClock` | the floor is raised to intro time and not to when the row left the window | `FloorFromRow` | 4 |
| `IntroAdmissionMutShortWindow` | a window of 3, which is less than two epochs of 2 | `SpentOnce` | 5 |
| `IntroAdmissionMutThreeEpochs` | a third epoch's proofs are accepted | `SpentOnce` | 5 |
| `IntroAdmissionMutUnbound` | a proof is not bound to its request | `SpentOnce` | 3 |
| `IntroAdmissionMutRowWithEnvelope` | the row is deleted with its envelope | `SpentOnce` | 5 |
| `IntroAdmissionMutNoRowCheck` | a retry does not look for an admission row | `SpentOnce` | 5 |
| `IntroAdmissionMutNoRate` | the hourly limit is not checked | `HourlyCount` | 4 |
| `IntroAdmissionMutPastOnly` | admissions in the future are not counted | `HourlyWindow` | 5 |
| `IntroAdmissionMutNoPending` | the pending limit is not checked | `PendingAtAppend` | 3 |
| `IntroAdmissionMutNoCapacity` | the capacity is not checked | `StoredBound` | 4 |
| `IntroAdmissionMutRetryCounts` | a retry writes a new row and takes a slot | `SlotStoresRequest` | 3 |
| `IntroAdmissionMutRetryExtends` | a retry changes the stored deadline | `ReceiptStable` | 3 |
| `IntroAdmissionMutSplitAdmit` | the row and the envelope are separate commits, and only the first happens | `StoredStays` | 2 |
| `IntroAdmissionMutNoTombstone` | a retry does not look for a tombstone | `NoEarlyReadmit` | 5 |
| `IntroAdmissionMutTombEarly` | the sweep deletes a tombstone before its deadline | `NoEarlyReadmit` | 6 |

Two mutants pass, and `check.sh` expects that. Each reaches exactly as many
states as the configuration of the code with the same constants:

- **`IntroRequestMutRedeemPending`** lets `redeem_intro` accept a pending
  request. An attempt gets a ticket only for an approved request, and an
  approved request never becomes pending again. So no attempt can report a
  result for a pending one, and the check can matter only if
  `intro_ticket`'s check fails too. `IntroRequestMutRedeemAny` breaks both.
- **`IntroAdmissionMutSetFloor`** sets the floor on each purge, even if the
  new value is lower. A purge deletes every row that left the window, so
  any row deleted later left it later. The `time_floor <` guard in
  `RaiseIntroFloor` is therefore redundant while nothing else deletes
  rows. The daemon's floor needs its maximum: `IntroRequestMutSetFloor`
  lowers it, because an approved request can be deleted long after its
  deadline.

**Reachability.** Each of these says that something never happens, and TLC
must disprove it.

| Configuration | What is reached | Disproves | Trace |
|---|---|---|---|
| `IntroRequestReachRedeemed` | a request is redeemed | `NeverRedeemed` | 10 |
| `IntroRequestReachDeclined` | a request is declined | `NeverDeclined` | 5 |
| `IntroRequestReachFailed` | an approved request fails | `NeverFailed` | 10 |
| `IntroRequestReachExpired` | a pending request expires, and its row is kept for a later copy (otherwise one sweep expires and deletes it) | `NeverExpired` | 8 |
| `IntroRequestReachDeletedSetBack` | a request is deleted, the floor is raised, and the clock goes back to the floor or before it | `NeverDeletedSetBack` | 7 |
| `IntroRequestReachRepeated` | a copy is settled again after its Ack was lost, with a mailbox that never serves an acknowledged copy | `NeverRepeated` | 7 |
| `IntroRequestReachRepeatedUnsent` | a copy is committed, its Ack is never sent, and it is settled again | `NeverRepeatedUnsent` | 6 |
| `IntroRequestReachOverlap` | two attempts for one request are both between their ticket and their report | `NeverOverlap` | 10 |
| `IntroRequestReachLateCommit` | a redemption's commit can still run after its attempt gave up | `NeverLateCommit` | 10 |
| `IntroRequestReachFull` | a full name has a timely new request waiting | `NeverFull` | 5 |
| `IntroRequestReachRemovedWhileRedeeming` | a name is removed during a fetch for redemption | `NeverRemovedWhileRedeeming` | 9 |
| `IntroRequestReachRemovedWithBatch` | a name is removed while a fetched batch holds a new request | `NeverRemovedWithBatch` | 4 |
| `IntroRequestReachJunkAcked` | a copy that does not open is acknowledged | `NeverJunkAcked` | 5 |
| `IntroRequestReachHandRedeemed` | a request is redeemed with the contact that was accepted by hand | `NeverHandRedeemed` | 10 |
| `IntroRequestReachFailedWithContact` | the gap that ADR-017 accepts: a request fails, and the contact accepted by hand stays | `NeverFailedWithContact` | 10 |
| `IntroRequestReachKeptLonger` | a row is kept longer for a later copy | `NeverKeptLonger` | 6 |
| `IntroAdmissionReachOnlyFloor` | a spent proof whose records are gone, whose epoch is current by the clock, and which only the floor refuses | `NeverOnlyFloor` | 5 |
| `IntroAdmissionReachRateFull` | only the hourly limit refuses | `NeverRateFull` | 3 |
| `IntroAdmissionReachRateFullAhead` | the hourly limit refuses, and every counted admission is in the future | `NeverRateFullAhead` | 4 |
| `IntroAdmissionReachPendingFull` | only the pending limit refuses | `NeverPendingFull` | 2 |
| `IntroAdmissionReachStoredFull` | only the capacity refuses | `NeverStoredFull` | 3 |
| `IntroAdmissionReachRowOnly` | only an admission row can answer a retry | `NeverRowOnly` | 4 |
| `IntroAdmissionReachTombOnly` | only a tombstone can answer a retry | `NeverTombOnly` | 4 |
| `IntroAdmissionReachReadmitted` | the same bytes are admitted twice | `NeverReadmitted` | 5 |
| `IntroAdmissionReachReadmittedInTime` | an acknowledged request is admitted again before its first deadline, after the clock went ahead and back | `NeverReadmittedInTime` | 7 |
| `IntroAdmissionReachOverPending` | more than `MaxPending` are pending after the clock is set back | `NeverOverPending` | 5 |
| `IntroAdmissionReachOverInRealTime` | more than `MaxHourly` are admitted in less than a `Window` of real time | `NeverOverInRealTime` | 5 |

### Intro abstractions, and what each could hide

- **The state after a crash is the last commit.** SQLite's own recovery is
  not modelled. A store that commits and then reports an error is the same
  as an answer that was lost.
- **Every request to the engine except the attempts' is one step.** A
  request that times out can still run later, which the model allows as a
  later step. For a fetch round it is `TakeUnanswered`, or a new serve of
  the copy. A change that made two such requests depend on their order
  would need them in `jobs`. A job reads its clock once here. If it could
  read it twice, the two values could differ.
- **An attempt's requests run in the order they were sent.** Erlang
  guarantees this only between one pair of processes. The model uses the
  order they reach the engine, and any order of sends can happen. If a
  later send from another process could arrive before an earlier one,
  `GetBlobWhileApproved` could fail without an overlap.
- **A fetch round reads its copies in any order,** and one round runs at a
  time. Serving a copy again does what a second round would. Hidden: a
  fault that needs the mailbox's order, or two rounds that each
  acknowledge.
- **Unopenable bytes are a fixed set.** A key rotation that makes good
  bytes unopenable, and the limit on attempts to open a request that
  crashes the opener (`limits.max_process_attempts`), are not modelled.
  Their Acks are deliberate drops.
- **An automatic approval may always be refused.** This covers a spent
  allowance and a contact name already in use. The allowance and its
  24-hour window are not checked, nor is the operator's refusal when a name
  is in use.
- **A refused carrier is left out of `Report` before `GetBlob`.** The
  ticket and the carrier policy are the same for every attempt at a
  request, so a refusal there means no `GetBlob` at all. Its ending is a
  "final" result, which the model allows after `GetBlob`. Letting one
  attempt be refused and another fetch would give `OverlapStrict` a trace
  that cannot happen.
- **The four attempts that may run at once, their order and their waits
  are not modelled.** An attempt may start at any time, which is safe. For
  liveness, hidden: an older request could wait indefinitely if newly
  approved requests, which start first, kept arriving faster than the four
  places became free.
- **One name, and no second name with its own queue.** A locator repeated
  across two names is not modelled. Each request has one invitation, so
  two tickets for one invitation are not either.
- **A proof is a pair, and the attacker has every pair from the start.**
  Real challenges cannot be predicted without the mailbox's secret, so the
  model allows more than the code does. No nonce satisfies two epochs.
- **One queue at the mailbox.** The floor and the purge are shared by
  every queue. Another queue's row can raise this queue's intro time more,
  never less, and it is not modelled.
- **Everything outside these steps is left out:** the cryptography, the
  cost of a proof, the erasure of tickets, the rotation of intro keys and
  their publishing (`daemon/name_keeper`), the requester's side
  (`daemon/intro_send`), and the paid postage methods. The simulation
  covers the requester and the erasure.

### When the intro models must change

- `daemon/engine`: `file_intro`'s order or its answers, `keep_longer`,
  `store_intro`, the order of checks in `redeem_approved` and
  `join_in_time`, or an
  intro job that becomes more than one transaction. A fix for finding 2
  above moves its configuration to "pass".
- `daemon/store`: `sweep_intro_requests`, `write_intro_end`, the
  `IntroRedeemed` change, `update_intro_names`, or the queries
  `ApprovedIntroTicket` and `RelationshipByInvitation`.
- `daemon/redeemer`: the steps of `attempt`, the rule in `due` of one
  attempt for each request, or how the attempts end with the redeemer. A
  redeemer that waits for them to end fixes finding 3.
- `daemon/intro_fetcher`: what `take_each` settles, or when `acknowledge`
  runs.
- `core/intro_request`, `intro.is_timely` and `intro.judge`: any change.
- `mailbox/service`: `known_request`'s three records, `has_room`, the order
  in `admit_request`, or `store_request`'s single transaction.
- `mailbox/store` and `mailbox/postage`: `intro_time`,
  `purge_intro_admissions`, `sweep`, `remove_envelope`, `accepted_epochs`
  or what a proof's hash includes. A window no longer than two challenge
  epochs fails as `IntroAdmissionMutShortWindow` does if it is shorter.
- `core/limits`: if the hourly window stops being longer than two epochs,
  or `Ahead` stops being longer than `Grace`.
