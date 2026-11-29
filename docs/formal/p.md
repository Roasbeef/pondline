# A P model of end-to-end delivery

This is a model of Pondline's message delivery protocol in the P language
(P 3.0.4), checked with P's systematic tester. It covers one relationship
between two daemons and one mailbox: commit-then-send outboxes, the
mailbox's idempotent append, tombstones, fetch and ack, the processed rule,
ADR-006 retransmission and fingerprints, ADR-004's implicit accept, the H2
ruling on repeated message identifiers and the quarantine ruling on poison
envelopes, with crashes at the commit points and a bounded menu of network
and mailbox faults.

The model lives in `formal/p/`. It is judged by more than passing: every
monitor is tripped by a mutant, four historical bugs are recovered by
restoring the rule each fix replaced, the fault budget under which liveness
is claimed is shown to be tight, and each recall has a control that passes.

The model found one defect in the design as it stood: **an envelope the
receiver already acknowledged, served again by the mailbox under the same
identifier and bytes, was never acknowledged again**. The receiver's
fetcher then fetched it forever, and enough of them at the head of a queue
blocked the queue until their retention deadlines. It is fixed (ADR-010,
addendum): the engine answers such an envelope `Repeat` and marks its
processed row unacknowledged, so the next round names it to the mailbox.
It is described in full under
[The counterexample](#the-counterexample-an-acknowledged-envelope-served-again).

The same project holds a second model, of pairing by spoken code (ADR-016),
described under [The rendezvous](#the-rendezvous). It found that the
failure count as first written did not see every guess the rendezvous can
obtain, so the cap did not bound them as ADR-016 says it does. The count's
redesign (reserve before the guess) is the model's design and passes; the
five paths are recalls that must keep failing
([What the model found](#what-the-model-found)).

## Running it

```sh
formal/p/check.sh      # the design test cases; non-zero on any bug
formal/p/judge.sh      # mutants, recalls, calibration, counterexamples;
                       # non-zero if any of them is NOT caught
```

Both compile the model first (`p compile` in `formal/p/`), run one checker
process at a time with a fixed seed (20261101) and fixed schedule counts,
and write logs and bug traces under `formal/p/out/`. `check.sh` runs every
design case twice, once with the random scheduler and once with PCT (10
priority switch points), which favours long delays of one machine: the
shape of a receiver offline for a day or a receipt slower than a window.
`check.sh 4` multiplies every budget by four. On the development machine
`check.sh` takes about twenty minutes, half of it the rendezvous cases, and
`judge.sh` about three (measured with another checker sharing the machine;
alone, the delivery half took about six).

P is a .NET tool: `dotnet tool install --global p --version 3.0.4`, with
the .NET 8 SDK. The scripts add `~/.dotnet/tools` to `PATH` and set
`DOTNET_ROOT` to `~/.dotnet` when it is unset.

To read a bug, open `out/<script>/<case>/BugFinding/Pondline_0_0.txt`.
`p check <dll> -tc <case> --replay <file>.schedule` replays it.

## What is modelled

| Machine | File | Mirrors |
|---|---|---|
| `Daemon` (two instances) | `PSrc/daemon.p` | `daemon/scheduler.gleam` (send, classify, retry), `daemon/store.gleam` (outbox rows, `record_send`, `copy_row`, `unacked`, `mark_acked`), `daemon/engine.gleam` (`handle_envelope`, `receive`, `retransmit_one`), `daemon/fetcher.gleam` (rounds: ack what is processed, fetch, process in order, stop at the first failure), `core/relationship.gleam` (`receive`, `in_awaiting`, `store_application`, `resend_receipt`), `core/retransmit.gleam` (`due_at`, `retransmit`) |
| `Mailbox` | `PSrc/mailbox.p` | `mailbox/service.gleam` (`append_to`, `replay`, `insert_new`, `fetch_batch`, `ack_envelopes`), `mailbox/store.gleam` (`sweep`), `mailbox/sql/envelopes.sql` (`LiveEnvelopes` order and limit) |
| `Timer` | `PSrc/mailbox.p` | the scheduler's tick, the receipt window and every backoff |
| `Clock` | `PSrc/mailbox.p` | the clock passing a message's expiry, learnt by each node separately |

Daemon A is the inviter. It commits an `Accept` (when pairing is in the
test case) and the agent's application messages, sends them, retransmits
stored rows whose receipt window passed, and reads receipts from its queue.
Daemon B is the joiner. It starts in `AwaitingAccept`, reads its queue,
stores application messages for its agent and queues receipts back to A.
Both run the same code; only the role differs.

**Durable and volatile state.** Everything a SQLite commit writes is
durable in the model: outbox rows with their status, copy count and
schedule, the sent-message state, the processed records and their acked
flag, fingerprints with their answer counts, deliveries, the spent ratchet
keys, the phase and the quarantine attempt counts. The in-flight set, the
fetcher's state and an epoch are volatile. A crash resets the volatile
state, bumps the epoch, and restarts from the durable state the way the
daemon does: every queued row is sent, every running schedule is re-armed,
and the fetcher begins a round, which acknowledges what was processed and
never acknowledged. Replies to requests from an older epoch are ignored, as
a reply to a dead connection is lost.

**Atomicity and crash points.** A P handler runs atomically, so a handler
is one transaction plus the sends that follow it. A crash point is a
nondeterministic choice placed between a commit and the network action that
must follow it: after an outbox commit and before its send (both the
agent's send and a retransmit copy), after an inbound commit and before the
next round's ack, and after an append's answer arrives and before it is
recorded (the append response lost).

**The inbound path** follows `handle_envelope` in order: the processed rule
(same identifier and digest is a `Repeat`, and nothing is committed);
quarantine (an envelope that failed `maxAttempts` times is recorded,
dropped and acknowledged); a transient process failure (nothing commits,
the attempt is counted); the fingerprint lookup (a known, undamaged
ciphertext goes to `resend_receipt`); decryption (a damaged ciphertext or a
spent key is dropped); then the phase and body. `store_application` checks
expiry, then the H2 rule, then stores, remembers the fingerprint with one
receipt, and queues the receipt in the same commit.

### Abstractions, and what each could hide

- **Cryptography is tokens.** A ciphertext is the tuple `(kind, msg, mid,
  seal, dmg, pad)`. Tuple equality is the digest. `(kind, mid, seal)` is the
  ratchet key a decrypt spends; `(mid, seal)` is the fingerprint. Sound for
  delivery properties because the protocol only ever compares, hashes and
  decrypts ciphertexts, and AEAD makes "decrypts" equivalent to "is an
  undamaged ciphertext under an unspent key". It hides everything about
  the ratchet's own state, including the bound on skipped message keys
  (`max_skipped_message_keys`): reordering deep enough to exceed it would
  lose messages and is not modelled.
- **Padding damage keeps the fingerprint.** `pad` changes the envelope
  digest and nothing else, because the zero padding is not authenticated
  (`core/envelope.gleam`) and the fingerprint hashes inside it (ADR-006).
- **Time is events.** "A receipt window passed" and "a backoff elapsed" are
  `Timer` events the scheduler delivers whenever it likes, so every
  ordering of windows against deliveries is reachable, including all copies
  sent before the receiver fetches anything. The doubling of the window is
  not modelled, and neither are durations: the model cannot say how long
  anything takes, only what happens in which order.
- **Expiry is one event per message per node.** The clock tells A, B and
  the mailbox separately, so their views of a message's expiry can differ
  in either direction, which covers clock skew. Receipts' own week-long
  expiry is not advanced. The mailbox sweeps a message's envelopes and
  tombstones when it learns the message expired, and refuses a new append
  of it from then on (every offered deadline is at most the expiry, so the
  real mailbox answers `BadDeadline`, which the sender retries).
- **Retention slack is one fault.** ADR-008 offers an original's retention
  deadline up to `retention_slack_seconds` short of the message's expiry,
  so its tombstone can go before the message expires. `fEarlySweep` removes
  one tombstone early. Envelopes swept early (the original lost to retention
  while the receiver is offline) are covered by `fLoss`, which is the same
  event at the receiver.
- **One relationship, one direction of application messages, a single
  mailbox holding both queues.** The joiner sends only receipts. Close,
  Reject, budgets (`Held`, `HeldFull`) and the handshake's `Initial` frame
  are not modelled; the joiner begins having sent its Hello.
- **Small numbers.** Two messages, `maxRetx = 2` and `maxAttempts = 2`
  (the limits are 5 and 5), one case with `maxRetx = 3`. Every argument
  below is about counts relative to `maxRetx`, so the small values exercise
  the same boundaries.
- **A fetch returns the whole queue** in insertion order unless a case sets
  `batchMax`. `cxBlock` sets it to one, standing in for
  `limits.fetch_batch_envelopes` (16).
- **Quarantine is modelled from the ruling, not from code.** It is being
  implemented on branch `dedup` (ADR-010 draft, `limits.max_process_attempts`
  and `packages/daemon/sql/004_attempts.sql`, uncommitted). The model
  counts an attempt for every process failure, transient ones included, as
  the draft's `limits.gleam` comment and `quarantine_test.gleam` describe.
- **H2 is modelled from branch `dedup`** (`relationship.open` and
  `receive(opened, history)`, commit 2aab7aa): a repeated identifier under
  different bytes advances the session, is processed and acknowledged, and
  earns no delivery and no receipt.

### Faults

Every fault is bounded by a per-test-case budget, so every run of a
correct model reaches a point where nothing is left to do.

| Fault | Where | Effect |
|---|---|---|
| `fDrop` | mailbox | a request or its response is lost; the client times out |
| `fDown` | mailbox | a request is answered `Unavailable` |
| `fDupReq` | mailbox | an Append is delivered again later; its answer goes nowhere |
| `fDup` | mailbox | one envelope is served twice in a batch |
| `fReorder` | mailbox | one envelope is moved to the head of its queue |
| `fLoss` | mailbox | a stored envelope is deleted after `Appended`, no tombstone |
| `fCorrupt` | mailbox | a stored envelope's ratchet bytes are damaged |
| `fPad` | mailbox | a stored envelope's padding is damaged |
| `fReplay` | mailbox | a ciphertext it holds or held is inserted under a new identifier |
| `fRestore` | mailbox | an acknowledged envelope is back under its own identifier at the head of the queue, its tombstone gone (a restore from backup) |
| `fEarlySweep` | mailbox | a tombstone is swept before its message expires |
| `fCrashA`, `fCrashB` | daemon | a crash at one of the commit points above |
| `fProcFailA`, `fProcFailB` | daemon | a transient store fault fails one process attempt |
| `fExpire` | clock | the clock passes one message's expiry |
| `fForge` | daemon A | A seals different bytes under an identifier it used |

**Spoiling faults.** A loss, a corruption and a quarantine each cost a
message one of its `1 + maxRetx` chances: one envelope of the message, or
one of its receipts, is gone. Every other fault is recovered without
spending a copy (the same bytes are retried under the same identifier, the
processed rule answers a duplicate, and so on). The design cases keep the
spoiling faults at or below `maxRetx` and budget the rest freely; the
calibration cases in the judge show that one more spoiling fault breaks
liveness, so the budget is the edge of the claim.

## Monitors

| Monitor | Kind | Rule | Source |
|---|---|---|---|
| `AtMostOnceDelivery` | safety | the agent sees each logical message at most once | spec §13.1, no replay-driven redelivery |
| `NoSendBeforeCommit` | safety | every ciphertext on the wire was committed to an outbox first | spec §13.1, §8.2 |
| `NoAckBeforeCommit` | safety | an envelope is acknowledged only after its processing committed | spec §13.1, §8.3 |
| `ReceiptOnlyForStored` | safety | a receipt is queued, and a sender marks `ReceivedByPeer`, only for a message the receiver stored | spec §7.3 |
| `NoExpiredDelivery` | safety | nothing the receiver's clock holds expired reaches its agent | spec §8.3 |
| `DeliveredAndReceipted` | liveness (hot) | every committed message whose expiry has not passed is eventually stored for the agent and its sender eventually commits the receipt | ADR-006 |
| `QueuesDrain` | liveness (hot) | every envelope a mailbox holds is eventually acknowledged or swept, so no envelope blocks its queue | the quarantine ruling, `docs/dst/plan.md` |

P reports a liveness violation in two ways. "Detected liveness bug in hot
state ... at the end of program execution" means every machine ran out of
work with an obligation open. "Detected potential liveness bug in hot
state" means a run stayed hot until the checker's fair-step bound (100,000
steps) ran out, which in this model only happens when something loops
forever: a fetcher retrying the same envelope, or fetching one it never
acknowledges. A correct run of this model ends in a few hundred steps.

## Test cases

Design cases (`PTst/design.p`, run by `check.sh`), budgets per scheduler:

| Case | Faults | Schedules |
|---|---|---|
| `tcHappy` | none | 200 |
| `tcNetwork` | drop 3, down 2, dupReq 2, dup 1, reorder 2 | 1000 |
| `tcCrash` | crash 2 on each daemon, drop 1 | 1000 |
| `tcMailbox` | loss 1, corrupt 1, pad 1, restore 1, earlySweep 1, reorder 1, drop 1 | 1500 |
| `tcReplay` | replay 2, loss 1, pad 1, crash B 1 | 1000 |
| `tcBoundReplay` | one message, replay 2, loss 2 | 1500 |
| `tcQuarantine` | process failures 2 on each daemon (one quarantine each), crash B 1, drop 1 | 1000 |
| `tcForger` | forge 1, reorder 1, drop 1 | 800 |
| `tcH2Off` | H2 off, quarantine on, forge 1 | 800 |
| `tcExpiry` | expire 1, earlySweep 1, loss 1, crash 1 on each, drop 1 | 1000 |
| `tcAll` | every fault class, spoils within the bound | 2000 |
| `tcThreeSpoils` | one message, `maxRetx = 3`, loss 2, corrupt 1, drop 1 | 1000 |
| `tcCtlTwoLosses` | one message, loss 2 | 800 |
| `tcCtlNoRetransmit` | retransmit off; drop 2, down 1, dupReq 1, dup 1, crash 1 on each | 600 |
| `tcCtlNoFingerprint` | fingerprint lookup off; the same faults | 600 |
| `tcCtlPreH2` | H2 and quarantine off, honest peer; drop 2, loss 1, crash B 1 | 600 |
| `tcCtlNoImplicitAccept` | implicit accept off; no faults | 200 |
| `tcCtlNoReack` | the pre-fix Repeat handling; every fault but restore and early sweep | 1000 |

Every design case asserts all seven monitors. All but `tcCtlNoReack`
run with `reackRepeat` on, which is the code's behaviour since the fix
(see the counterexample). The `tcCtl*` cases are controls for the judge:
each keeps a rule the judge restores and drops the fault that breaks it.

`check.sh` output:

```text
== compiling
tcHappy                random    200 schedules  ok
tcHappy                pct       200 schedules  ok
tcNetwork              random   1000 schedules  ok
tcNetwork              pct      1000 schedules  ok
tcCrash                random   1000 schedules  ok
tcCrash                pct      1000 schedules  ok
tcMailbox              random   1500 schedules  ok
tcMailbox              pct      1500 schedules  ok
tcReplay               random   1000 schedules  ok
tcReplay               pct      1000 schedules  ok
tcBoundReplay          random   1500 schedules  ok
tcBoundReplay          pct      1500 schedules  ok
tcQuarantine           random   1000 schedules  ok
tcQuarantine           pct      1000 schedules  ok
tcForger               random    800 schedules  ok
tcForger               pct       800 schedules  ok
tcH2Off                random    800 schedules  ok
tcH2Off                pct       800 schedules  ok
tcExpiry               random   1000 schedules  ok
tcExpiry               pct      1000 schedules  ok
tcAll                  random   2000 schedules  ok
tcAll                  pct      2000 schedules  ok
tcThreeSpoils          random   1000 schedules  ok
tcThreeSpoils          pct      1000 schedules  ok
tcCtlTwoLosses         random    800 schedules  ok
tcCtlTwoLosses         pct       800 schedules  ok
tcCtlNoRetransmit      random    600 schedules  ok
tcCtlNoRetransmit      pct       600 schedules  ok
tcCtlNoFingerprint     random    600 schedules  ok
tcCtlNoFingerprint     pct       600 schedules  ok
tcCtlPreH2             random    600 schedules  ok
tcCtlPreH2             pct       600 schedules  ok
tcCtlNoImplicitAccept  random    200 schedules  ok
tcCtlNoImplicitAccept  pct       200 schedules  ok
tcCtlNoReack           random   1000 schedules  ok
tcCtlNoReack           pct      1000 schedules  ok
```

## The judge

`judge.sh` runs every case in `PTst/judge.p` and requires a bug from the
named monitor. P stops at the first bug, so the schedule count is the
number of schedules the random scheduler needed (seed 20261101).

```text
mutReencrypt             caught at schedule 1     <ErrorLog> Assertion Failed: PSpec/safety.p:11:7 message 0 delivered to the agent twice
mutSendBeforeCommit      caught at schedule 1     <ErrorLog> Assertion Failed: PSpec/safety.p:30:7 ciphertext <kind:0, msg:0, mid:0, seal:0, dmg:False, pad:False, > sent before it was committed
mutAckBeforeCommit       caught at schedule 1     <ErrorLog> Assertion Failed: PSpec/safety.p:50:9 envelope 1001 acknowledged before its processing committed
mutReceiptForExpired     caught at schedule 59    <ErrorLog> Assertion Failed: PSpec/safety.p:67:7 receipt queued for message 0, which was never stored
mutIgnoreExpiry          caught at schedule 59    <ErrorLog> Assertion Failed: PSpec/safety.p:86:7 message 0 delivered after the receiver saw it expire
mutTightAnswers          caught at schedule 51    <ErrorLog> PImplementation.DeliveredAndReceipted detected liveness bug in hot state 'Owed' at the end of program execution.
recallNoRetransmit       caught at schedule 1     <ErrorLog> PImplementation.DeliveredAndReceipted detected liveness bug in hot state 'Owed' at the end of program execution.
recallNoFingerprint      caught at schedule 3     <ErrorLog> PImplementation.DeliveredAndReceipted detected liveness bug in hot state 'Owed' at the end of program execution.
recallPreH2              caught at schedule 1     <ErrorLog> PImplementation.DeliveredAndReceipted detected potential liveness bug in hot state 'Owed'.
recallNoImplicitAccept   caught at schedule 1     <ErrorLog> PImplementation.DeliveredAndReceipted detected liveness bug in hot state 'Owed' at the end of program execution.
calibSpoils              caught at schedule 26    <ErrorLog> PImplementation.DeliveredAndReceipted detected liveness bug in hot state 'Owed' at the end of program execution.
calibQuarantine          caught at schedule 273   <ErrorLog> PImplementation.DeliveredAndReceipted detected liveness bug in hot state 'Owed' at the end of program execution.
cxGeneric                caught at schedule 1     <ErrorLog> PImplementation.QueuesDrain detected potential liveness bug in hot state 'Holding'.
cxRestore                caught at schedule 1     <ErrorLog> PImplementation.QueuesDrain detected potential liveness bug in hot state 'Holding'.
cxBlock                  caught at schedule 2     <ErrorLog> PImplementation.DeliveredAndReceipted detected potential liveness bug in hot state 'Owed'.
cxLateRetry              caught at schedule 22    <ErrorLog> PImplementation.QueuesDrain detected potential liveness bug in hot state 'Holding'.
```

A count of 1 means the first random schedule already broke the rule. The
checker's faults fire with probability one half at each opportunity, and
the restored rules sit on the main path, so most of these need no search.
The counts are not the evidence that the faults matter; the controls are.
The mutants found later (`mutReceiptForExpired` and `mutIgnoreExpiry` need
the clock to pass an expiry between a send and its delivery,
`calibQuarantine` needs two process failures on one envelope plus two
losses) show the checker reaching the narrower interleavings too.

### Every monitor is falsifiable

| Monitor | Mutant | Caught at schedule |
|---|---|---|
| `AtMostOnceDelivery` | `mutReencrypt`: a retransmit is sealed again from the current session, a new message under a new identifier (ADR-006, "Why the same bytes") | 1 |
| `NoSendBeforeCommit` | `mutSendBeforeCommit`: the agent's message is appended before its row commits | 1 |
| `NoAckBeforeCommit` | `mutAckBeforeCommit`: the fetched batch is acknowledged before it is processed | 1 |
| `ReceiptOnlyForStored` | `mutReceiptForExpired`: an expired message, which is not stored, is answered with a receipt | 59 |
| `NoExpiredDelivery` | `mutIgnoreExpiry`: `store_application` skips the expiry check | 59 |
| `DeliveredAndReceipted` | the four recalls, the calibration cases, `mutTightAnswers` and `cxBlock` | below |
| `QueuesDrain` | `cxRestore`, `cxLateRetry`, `cxGeneric` | below |

### Blind recall of real history

Each recall restores the rule a fix replaced and adds one generic fault
class from the menu, with nothing aimed at the code path. Each has a
control in the design cases that keeps the old rule and drops the fault,
and passes.

| Recall | Old rule restored | Fault added | Report | Schedule | Control |
|---|---|---|---|---|---|
| (a) `recallNoRetransmit` | stop at `Appended` (before ADR-006) | loss 1, drop 1 | `DeliveredAndReceipted`, end of execution | 1 | `tcCtlNoRetransmit` passes |
| (b) `recallNoFingerprint` | no fingerprint lookup (ADR-006 without its receiver half) | loss 1, drop 1 | `DeliveredAndReceipted`, end of execution: a delivered message whose receipt was lost never earns another | 3 | `tcCtlNoFingerprint` passes |
| (c) `recallPreH2` | a repeated identifier fails the store's `UNIQUE (contact, message_id)`, no quarantine | forge 1, drop 1 | `DeliveredAndReceipted`, potential liveness: the fetcher retries the poisoned envelope forever and the message behind it never arrives | 1 | `tcCtlPreH2` passes; `tcH2Off` (quarantine alone) passes |
| (d) `recallNoImplicitAccept` | an application message in `AwaitingAccept` advances the session and is dropped (before ADR-004) | reorder 1, drop 1 | `DeliveredAndReceipted`, end of execution | 1 | `tcCtlNoImplicitAccept` passes |

Recall (b) shows the second half of ADR-006's argument concretely: without
the lookup the copy fails to decrypt (its key is spent), so it is never
delivered twice, but it is never answered either.

## New knowledge

### The retransmit bound is exact, and quarantine and replays fit it

ADR-006 sends at most `max_retransmits` copies and answers a remembered
ciphertext at most `max_retransmits` times beyond the first receipt. The
DST swarm runs faults at random rates and could only say that campaigns
passed. The model establishes the bound as a count, for the configurations
checked (one or two messages, `maxRetx` of 2 and 3):

- **Holds at the bound.** With at most `maxRetx` spoiling faults (losses
  and corruptions in either queue, and quarantines) and any mix of the
  non-spoiling faults, crashes and expiry, every committed unexpired
  message is delivered once and receipted (`tcMailbox`, `tcAll`,
  `tcThreeSpoils`, `tcCtlTwoLosses`).
- **Fails one past it.** `calibSpoils` (three spoils, `maxRetx = 2`) is a
  liveness violation, found at schedule 26.
- **Quarantine is a spoil.** `calibQuarantine` is `tcCtlTwoLosses` plus
  enough transient process failures to quarantine one envelope: it fails
  (schedule 273) where the control passes. The draft
  `limits.max_process_attempts` comment on branch `dedup` says dropping an
  honest message this way "loses nothing for good" because the sender
  retransmits. That holds while the message has a copy left; a quarantine
  of the last copy, or of the last receipt, loses it, exactly as a mailbox
  loss would. A transient store fault that lasts five fetch rounds now
  costs a copy, which before quarantine it did not.
- **Replays do not lower the bound.** A replaying mailbox spends the
  receiver's answers, but every answer it provokes sends a receipt that
  reaches the sender unless that receipt is also lost, so starving the
  sender still takes `maxRetx + 1` lost receipts. `tcBoundReplay` (two
  replays and two losses at `maxRetx = 2`) passes.
- **The answer bound is the smallest that works.** `mutTightAnswers`
  answers one time fewer (`receipts >= max_retransmits` instead of `>`); it
  fails at `maxRetx` spoils (schedule 51), the configuration
  `tcCtlTwoLosses` passes with. The off-by-one in
  `relationship.check_answerable` is load-bearing: `known.receipts >
  limits.max_retransmits` is right and `>=` would lose messages.

### The counterexample: an acknowledged envelope served again

This section describes the defect as the model found it, in the code as it
stood before the fix; the fix and how it is tested follow at the end.

**Claim.** If a mailbox serves an envelope the receiver has already
acknowledged, under the same identifier and with the same bytes, the
receiver never acknowledges it again. The mailbox keeps serving it until
its retention deadline, the fetcher loops on it without pause, and enough
of them at the head of a queue stop every later envelope from being
fetched.

**Found by** the design case `tcExpiry` in the first version of the model,
with no fault aimed at it. That first trace relied on a slip in the model's
mailbox, which accepted an append of a message it had already swept for
expiry; the real mailbox refuses such an append (`BadDeadline`). With the
slip fixed, the same defect is reachable through two paths the real system
has, `cxRestore`/`cxBlock` and `cxLateRetry` below, and the generic fault
mix of `tcAll` finds it at once when the code's behaviour is restored
(`cxGeneric`, schedule 1).

**The path, in protocol terms** (`cxBlock`, schedule 2, minimal:
two messages, no pairing, one restore, a batch of one):

1. A appends message 0 as envelope E and message 1 as envelope F. B fetches
   E, commits the delivery, the receipt and `Processed(E, digest)`, and
   acknowledges E in its next round. The mailbox deletes E and writes its
   tombstone; B marks E acknowledged.
2. The mailbox serves E again, at the head of the queue, with the same
   identifier and bytes. Two real events do this:
   - **A restore.** The mailbox's database is restored from a backup taken
     before the acknowledgement (or a replica that lagged is promoted). E
     and its old position come back, and its tombstone was never written.
   - **A late retry** (`cxLateRetry`). A's first append of E was stored,
     but A never saw the answer and kept retrying. ADR-008 offers the
     original's retention deadline `retention_slack_seconds` short of the
     message's expiry, and the tombstone lives only until that deadline. A
     retry that arrives in the last hour before the message expires finds
     neither E nor its tombstone, and `insert_new` stores E again.
3. B fetches E. `handle_envelope` finds `Processed(E)` with the same digest
   and answers `Repeat`, committing nothing. That is correct for safety:
   the message is not delivered again.
4. B's next round acknowledges what `unacked` returns, the processed rows
   with `acked = 0`. E's row says `acked = 1`, so E is never named in an
   `Ack` again.
5. The fetcher starts the next round at once after any non-empty batch, so
   it fetches E again, gets `Repeat` again, and loops without the long poll
   that paces a quiet queue.
6. With a batch of one, F sits behind E and is never fetched. A's copies of
   message 1 are appended behind E too. A runs out of copies, and message 1
   is never delivered: `DeliveredAndReceipted` reports it.

**The same in the code, before the fix** (`8b290bd`). `handle_envelope`
answered a processed record with the same digest `Ok(Repeat)` and
committed nothing. `ack_pending` in `daemon/fetcher.gleam` acknowledges
only what `engine.unacked` returns, the processed rows with `acked = 0`
(`Unacked` in `daemon/sql/inbound.sql`), and `mark_acked` set the flag to
1 for good; `process_batch` discards the `Handled` value, so a `Repeat`
was never acknowledged on the spot either. `polled` starts the next round
at once after a finished one ("the long poll is what paces a quiet
queue"), and a queue holding a zombie is never quiet. On the mailbox side:

- `mailbox/sql/envelopes.sql:18` (`LiveEnvelopes`) returns the oldest
  `limits.fetch_batch_envelopes` (16) live envelopes `ORDER BY seq`, so
  sixteen zombies at the head (a restored backup puts them back at their
  old positions) hide everything behind them.
- `mailbox/service.gleam:515` (`append_to`) answers a repeat from the
  stored envelope or the tombstone, and otherwise inserts;
  `mailbox/store.gleam:1274` (`sweep`) deletes tombstones past their
  deadline (`DeleteStaleTombstones`).
- The pure simulation does not show this: `core/world.gleam:1036` (`ack`)
  acknowledges every stored envelope whose processed record matches, with
  no acknowledged flag, so its honest shell is more forgiving than the
  daemon's. The shell DST in `packages/sim` ran the real fetcher, but none
  of its fault classes served an acknowledged envelope again under its own
  identifier; the `restore` class now does (below).

**Consequences.** Safety holds: nothing is delivered twice. Liveness does
not. After a mailbox restore, every queue with an acknowledged envelope in
the backup spins its fetcher (one Tor round trip per spin) until those
envelopes' retention deadlines, up to `message_retention_seconds` (a week)
after their original appends. A queue with sixteen or more of them at its
head delivers nothing for that long, which outlasts the 31 hours of
retransmits, so messages behind them expire undelivered. The late-retry
path needs a sender that got no answer for about a week, and costs one
zombie for at most `retention_slack_seconds`; it matters because it needs
no operator action.

**The fix** (ADR-010, addendum). `engine.gleam:1095` (`repeat`) answers
a `Repeat` by marking the envelope's processed row unacknowledged
(`daemon/store.gleam:1772`, `mark_unacked`; `MarkUnacked` in
`daemon/sql/inbound.sql`), so the next round's `ack_pending` names it and
the mailbox deletes it and writes a fresh tombstone. The fetcher keeps its
one rule, acknowledge exactly what the store says is committed and
unacknowledged. The processed row and its digest stay, so nothing is
delivered twice; a repeat counts no quarantine attempt; and a queue that
retires between the repeat and the next round still owes the
acknowledgement, so the fetch manager drains it. Acknowledging every
`Repeat` from the fetched batch was the other shape; it would give the
fetcher a second source of acknowledgements, and a fetcher that retired or
crashed before naming the repeat would leave it at the mailbox.

**How the model carries it.** `reackRepeat` (in `tCfg`) is the fix: a
`Repeat` whose envelope is already marked acknowledged clears the mark, so
the next round names it again. It is on in `Base()` and in every design
case except `tcCtlNoReack`, which runs the pre-fix handling under every
fault but the two that serve an acknowledged envelope again, as the
control. `cxRestore`, `cxBlock`, `cxLateRetry` and `cxGeneric` stay in the
judge as recall cases with the flag off: they document the defect and
must keep failing.

**Tested in the code.** `test/daemon/reack_test.gleam` in `packages/daemon`
stages both paths against a real mailbox with a full batch of sixteen
zombies and a seventeenth message behind them; both time out without the
fix. The shell DST's `restore` fault class (`sim/restore`) restores every
acknowledged envelope from a backup the mailbox's own database keeps; on
the pre-fix code the swarm finds the defect blind (`queues_drained`, and
the runner's livelock check on the fetcher's spin).

## Open gaps

- **Durations.** The model orders events and cannot compare times, so it
  says nothing about whether the doubling window, the slack and the
  backoffs interact well in wall-clock terms (for example a receiver
  offline for longer than 31 hours but less than a week). That needs a
  model with explicit time.
- **Not modelled:** Close and Reject (and their retransmits), budgets and
  `HeldFull`, the handshake's `Initial` frame (which ADR-006 does not
  retransmit; a quarantine of it would strand the pairing just as a mailbox
  loss does), the skipped-message-key bound, more than one relationship or
  queue per daemon, and several daemons' fetchers sharing a mailbox.
- **Quarantine is modelled from its ruling.** When ADR-010 and its code
  land, compare the attempt counting (which failures count, when the count
  is written, whether the check precedes the processed rule) with
  `Process` in `PSrc/daemon.p`.
- **Byzantine peers** are modelled only as the H2 forger. A peer sending
  receipts for messages it never received is out of scope; the
  `ReceiptOnlyForStored` monitor assumes an honest receiver.
- **Small scopes.** The verdicts are for two messages and `maxRetx` of 2
  or 3, explored by random and PCT scheduling, not exhaustively. The
  counting arguments above say why larger values should behave the same;
  the model does not prove it.

## The rendezvous

The same project holds a second model, of pairing by spoken code
(ADR-016): the rendezvous slot at the inviter's mailbox, the two daemons'
runs over it, the durable failure count and its cap, and the parties who
may attack them. The two models share the project, the scripts and the
seed, and nothing else; every rendezvous name starts `Rv` or `rv_`.

What it is for is the part of ADR-016 that ProVerif cannot see.
`docs/formal/crypto.md` shows that one run of the exchange gives an active
attacker one test of the code against each side and nothing offline. That
is a claim about one run. ADR-016 then rests its whole bound on the shell
around the runs: each daemon steps only on the first message at each
index, so a run is never more than two guesses; every guess the attacker
obtains is counted by the side that gave it; and a daemon that has counted
three failures in a day refuses codes. Those are claims about retries,
timeouts, deadlines, restarts and a mailbox that lies, across many runs,
and that is what this model checks.

It found that the second claim did not hold in the code as first written:
**a guess could end a run without being counted**, by five paths, so the
cap did not bound what the rendezvous could test. The failure count has
been redesigned (reserve before the guess, refund on verified success,
fail closed; `dcfc092`, "daemon: reserve a rendezvous guess before
spending it"), and the model's design is that redesign: every design case passes under it, and each of
the five paths is a recall in the judge that runs the count as it was and
must keep failing. All of it is under
[What the model found](#what-the-model-found).

### Running it

The rendezvous cases are part of the same two scripts: `check.sh` runs the
fifteen `tcRv*` design cases after the delivery cases, and `judge.sh` runs
the seventeen rendezvous mutants and six recalls after the delivery ones.
One case can be run alone:

```sh
cd formal/p && p compile
p check PGenerated/PChecker/net8.0/Pondline.dll -tc tcRvMitm -s 400 --seed 20261101
```

A rendezvous schedule plays a whole slot lifetime and more on the logical
clock, so it costs ten to fifty times a delivery schedule and the budgets
are smaller. On the development machine the rendezvous half of `check.sh`
takes about ten minutes and the rendezvous half of `judge.sh` under a
minute and a half.

### What is modelled

| Machine | File | Mirrors |
|---|---|---|
| `RvMailbox` | `PSrc/rv_mailbox.p` | `mailbox/service.gleam` (`open_rendezvous`, `place_rendezvous`, `claim_rendezvous`, `bind_claimant`, `repeat_claim`, `send_rendezvous`, `file_message`, `fetch_rendezvous`, `close_rendezvous`, `find_side`, `side_of`), `mailbox/store.gleam` (`live_rendezvous`, `live_rendezvous_at`, `purge_expired_rendezvous`, the sweep), `mailbox/sql/003_rendezvous.sql`; and, with `mitm`, the mailbox as the attacker in the middle |
| `RvDaemon` (two instances) | `PSrc/rv_daemon.p` | `daemon/api.gleam` (`invite_code`, `accept_code`, `check_failures`, `record_failure`, `lifetime_ms`, `rendezvous_call`), the engine's failure-count jobs and `daemon/store` (`rendezvous_failures`, `record_rendezvous_failure`, `sql/006_rendezvous_failures.sql`), and the reservation and refund of the reserve design |
| `RvRun` | `PSrc/rv_daemon.p` | `daemon/pairing.gleam` (`run_inviter`, `inviter_steps`, `run_joiner`, `joiner_steps`, `await_message`, `fetch_once`, `first_at`, `send_message`, `judge_send`, `close`, `linger`, `unclaimed`, `unanswered`, `verdict_ending`, `settle_ending`, and the registry's deadline and `clean_up`), with `core/rendezvous.gleam`'s steps as verdicts |
| `RvClock` | `PSrc/rv_attacker.p` | the poll clock every wait and deadline is measured on |
| `RvAttacker` | `PSrc/rv_attacker.p` | a third party with no mailbox privileges |
| `RvDriver` | `PTst/rv_world.p` | both operators: `invite create --code`, reading the code out, `invite accept --code`, restarts |

Daemon A is the inviter and daemon B the joiner. Each round the driver has
A make one or more codes; each code is read to B's operator, who enters it
on time, late (after the slot has ended), at random, or never, correctly
or with a misheard word. A checks its failure count, opens a slot (its own
identifier and two capabilities), and starts a run whose lifetime is the
slot's remaining life, under a registry deadline of that lifetime plus the
slack. B checks its own count, claims the nameplate and runs the joiner's
half on the slot's shortened life. Each run waits, sends and closes as
`daemon/pairing` does.

**Every wait is `weft/poll`.** An attempt is made at once; an answer of
nothing, or `Unavailable`, is tried again at the next tick while the
deadline has not passed; and one attempt is made at the deadline itself
(`weft/poll`'s contract). A call the mailbox answers arrives at once; a
call it loses or holds times out after `call_ms` (or, for an open and a
claim, a ticket call's budget), and an attempt started at the deadline runs
to its end. That is how a run overruns its deadline by up to one call per
remaining step, and its close by `close_ms` and one more call, which is the
bound monitor 6 holds the runs to.

**The steps, as the code takes them.** `first_at`: the first message of a
batch decides, nothing is a retry, and a first message at any other index
is `Interfered`. A message of the wrong kind at a step is
`MalformedMessage`, which ends the run `Stalled`. A lost wait before `m1`
is `NeverClaimed` unless it was interference (`unclaimed`); a lost wait for
`m4` after `m3` was stored is `ConfirmationFailed` unless it was
interference (`unanswered`); every other loss is `Stalled`. The inviter
seals `m4` once and every resend carries the same bytes; it then lingers
on index 2 until the joiner closes or the slot ends.

**The failure count** is a list of rows at each daemon, each written by
one run and kept across restarts; a daemon refuses to start a run when the
cap's worth lies inside the window (`check_failures`). Writing a row is an
engine call: the run waits for its answer and nothing else happens
meanwhile. `tRvCfg.reserve` picks the design.

- **The reserve design** (`reserve`, true in `RvBase()`; the code since
  `dcfc092`). The inviter
  reserves a row when `m3` arrives, before `inviter_release`; the joiner
  when `m3` is computed, before it is sent. The reservation is refused once
  the cap's worth of rows lies in the window, in the same engine step that
  counts them. Refused, the inviter checks nothing and the joiner sends
  nothing; both close and end `Stalled`. Granted, the inviter checks: a
  match gives the row back and releases `m4`, a mismatch keeps it. The
  joiner gives its row back only when `m4` opens; every other ending keeps
  it. There is nothing to record at `settle_ending`.
- **The count before it** (`reserve` false, the recalls: the code before
  `dcfc092`). Only `ConfirmationFailed` is recorded, at `settle_ending`,
  after the run's close, and the cap is checked only when a run starts.

**The registry.** An inviter's run is cut off at its lifetime plus
`run_slack_ms` wherever it is, its own close included; it reports
`Stalled`, records nothing at settle, and its slot is closed by a cleanup
close of its own. The joiner's run has no registry: it runs in the caller.

**Restarts.** A restart bumps the daemon's epoch and kills every run it
holds; a killed run reports `ELost` and closes nothing, and a request a
run made from an older epoch is one the dead process never made, so it is
never answered. The rows already written stay.

### Abstractions, and what each could hide

- **Cryptography is a verdict.** A message names its author, the author's
  run, the code the author holds (the attacker's is a candidate), the slot
  it was built on, and the message it answers. A step succeeds exactly when
  both sides hold the same code and slot and the message answers the one
  this side sent; a side with the wrong code learns only what the protocol
  reveals. This is the interface `docs/formal/crypto.md` establishes, taken
  as given: the model says nothing about whether one run leaks more than
  one test per side, only about how many runs, and how many verdicts per
  run, the shell allows.
- **A guess is a verdict against an honest party.** The attacker obtains
  one against the inviter when the inviter checks an `m3` in a session
  whose `m1` the attacker chose, and one against the joiner when it holds
  an `m3` the joiner computed in answer to an `m2` it chose: the mailbox in
  the middle the moment the send reaches it, before it answers, and a third
  party when it reads `m3` from its own slot. It is counted once per message
  the honest side computed, however often it is read (`eRvGuess`, its
  `key`).
- **Time is a logical clock in units of ten seconds.** It advances only
  when every run, the driver and the attacker are waiting on it, so an
  honest exchange takes no time and a slot expires only while somebody
  waits. The limits in model units: a slot lives 60 from its open and at
  most 12 after its claim; a call's budget is 6, an open's or claim's 12,
  and an open or claim is retried for 24; a close keeps trying for 3; the
  registry's slack is 10 (95 s rounded up). The long poll is not modelled:
  a fetch that finds nothing tries again at the next tick, so an honest
  exchange is slower in the model than in the code, never faster. An engine
  call takes no time. At a case's horizon the operators stop making and
  entering codes, and the clock runs on until the longest a run can take
  has passed (`RvStop`), so a run still going when it stops is one that
  never ends, not one the case cut short.
- **The failure window is 40 units**, not 24 hours: longer than a run and
  shorter than a case, which is all the cap's argument needs. Cases that
  study the cap across rounds lengthen it.
- **Small worlds.** Three nameplates (one where recycling is the point),
  four to six codes, at most two invitations at once. The mailbox's caps
  (four live slots per grant, a thousand per mailbox) and the
  one-in-a-thousand chance of a blind claim are not modelled; with three
  nameplates a blind claim hits often, which is the point of `tcRvBlind`,
  and a recycled nameplate is reachable at once, where the real mailbox
  draws from a million.
- **No clock skew.** The mailbox reads the client's clock as its own, so
  `lifetime_ms`'s fallback to the cap is never taken.
- **The ticket is not modelled.** That it is minted and `BlobStored`
  before the slot exists is held by construction in `invite_code`, and no
  test isolates it; the model starts at the open. Body sizes, `TooLarge`
  and the per-side index bound appear only as an answer no honest mailbox
  gives.

### Attackers

Three kinds, each bounded by a budget so every run ends.

- **The external attacker** (`RvAttacker`) reaches the slot only through
  the honest service. It may claim a nameplate it overheard ahead of the
  joiner and play joiner with a candidate code, or claim and stay silent;
  claim nameplates at random; open slots of its own and, when a late joiner
  claims a recycled nameplate, play inviter, read the joiner's `m3` and then
  release an `m4` that opens (a right candidate) or spoil the end with junk
  at index 1, a message at index 2, nothing, or a close; and present
  capabilities of neither side to send, fetch or close.
- **The mailbox in the middle** (`mitm`) keeps the honest store underneath
  and on top may forge messages as the joiner to the inviter and as the
  inviter to the joiner, serve two messages at one index, serve a message
  past the expected one, hold an answer for a while or for ever, answer a
  false `Unauthorized`, and answer what no honest mailbox would (`Conflict`,
  a wrong kind). Its late strategy (`mitmLate`) answers the inviter's last
  wait for `m3` just before the call times out and holds every close.
- **The network** in front of an honest mailbox loses a request or its
  answer, answers `Unavailable`, or delivers a request twice.

The honest mailbox announces what it does (`eRvOpened`, `eRvClaimed`,
`eRvAccess`, `eRvServed`), and monitors 4 to 6 check those announcements.
What the mailbox in the middle forges is not announced: those three are
claims about an honest mailbox, and a lying one is held to monitors 1 to 3
and 7 instead.

### Monitors

`PSpec/rv_safety.p` and `PSpec/rv_liveness.p`, numbered as in their
comments.

| | Monitor | Kind | Rule | Source |
|---|---|---|---|---|
| 1 | `RvGuessPerCode` | safety | against one code the attacker obtains at most one verdict from each side | ADR-016, "two guesses per run"; addendum, first message at each index |
| 2 | `RvReleaseConfirmed` | safety | an inviter seals `m4` only after a confirmation from a joiner holding its code and slot, at most once per run, and every send of `m4` carries the bytes it sealed | ADR-016, "`m4` is sealed once"; `inviter_release` |
| 3 | `RvAcceptReleased` | safety | a joiner accepts a hand-off only if a holder of its code released it on its slot | ADR-016, the joiner's proof is `m4`'s tag |
| 4 | `RvFirstClaim` | safety | a claimed slot's holder is never replaced, and no later claimant reads or writes it | ADR-016, "the first claim stands" |
| 5 | `RvIsolation` | safety | only a side's own capabilities act for it, and no side is served its own messages | `side_of`, `fetch_rendezvous` |
| 6 | `RvSlotLife` | safety | an expired slot is invisible to every operation whether or not the sweep has run; a message is served only from the slot it was filed to, so a recycled nameplate carries nothing over; a run ends within four calls and a close of its slot's expiry | `live_rendezvous`, `003_rendezvous.sql`; `daemon/pairing`, "Time" |
| 7 | `RvCounting` | safety | a settle record is only ever of `ConfirmationFailed`; no reservation is granted with the cap's worth of rows in the window; a reservation is given back only by a run that verified its peer; a joiner whose `m3` was stored and whose wait for `m4` ended by the slot going or the time running out ends `ConfirmationFailed` and leaves a row; no run starts with the cap's worth in the window | ADR-016, "Failures are told apart and counted"; addendum; the reserve design |
| 7 | `RvGuessCounted` | safety | every failed guess the attacker obtains against an honest run has left a row at that run's daemon by the time the run ends, however it ends, a restart included | ADR-016, Consequences: "which is what the failure count bounds"; addendum |
| 7 | `RvGuessBound` | safety | failed guesses against one daemon inside one window are at most the cap | the cap's consequence |
| 8 | `RvRunsEnd` | liveness (hot) | every run that started ends | `daemon/pairing`, "closes the slot on every path" |
| 8 | `RvOutcomes` | liveness (hot) | with an honest mailbox, the same code on both sides pairs both; a misheard word fails confirmation on both; a code nobody claims ends never claimed | ADR-016, the four endings |

The counting monitors read the rows from what the daemon announces as it
writes and deletes them, not from the run's own account, so they see the
count the daemon decides by. `RvGuessCounted` is the per-run rule that
makes the cap mean anything, and `RvGuessBound` its consequence across
runs. `RvGuessCounted` has no exception for a run a restart took: a row
written before the verdict survives the restart, so under the reserve
design there is nothing to excuse, and a model that excused it would miss
the third finding below.

### Test cases

Design cases (`PTst/rv_design.p`, run by `check.sh`), budgets per
scheduler:

| Case | World | Schedules |
|---|---|---|
| `tcRvHappy` | two honest daemons, one code | 100 |
| `tcRvBusy` | `Unavailable` 3, duplicated requests 3 | 200 |
| `tcRvLossy` | lost requests or answers 3, `Unavailable` 2, duplicates 2 | 200 |
| `tcRvNever` | nobody claims | 100 |
| `tcRvMisheard` | the joiner was told a wrong word | 200 |
| `tcRvAttJoiner` | an attacker overhears the nameplate and claims first, as a joiner or silent; probes 2 | 300 |
| `tcRvBlind` | blind claims 3 over three nameplates, `Unavailable` 1 | 200 |
| `tcRvRecycle` | one nameplate, two rounds, joiner on time or late, probes 3 | 150 |
| `tcRvAttInviter` | one nameplate, a late joiner, an attacker opening slots to catch it | 100 |
| `tcRvMitm` | the mailbox in the middle: forge 4, hold 2, lie 2, nonsense 2 | 400 |
| `tcRvCap` | six rounds, an attacker claiming every code first | 60 |
| `tcRvConcCap` | three rounds of two codes at once, the mailbox playing joiner to both | 300 |
| `tcRvRestart` | three rounds, a restart of each daemon, an attacker | 150 |
| `tcRvLate` | the mailbox's late strategy against the inviter | 200 |
| `tcRvCrash` | three rounds of an attacker playing joiner, lost closes 4, restarts of the inviter 3 | 300 |

Every case asserts monitors 1 to 7 and `RvRunsEnd`, with `RvGuessBound` at
the cap itself; the cases with an honest mailbox and a stated outcome
(`tcRvHappy`, `tcRvBusy`, `tcRvNever`, `tcRvMisheard`) assert `RvOutcomes`
as well. Five are the controls of the recalls below, each a recall's
world under the reserve design: `tcRvMitm`, `tcRvAttInviter`, `tcRvCrash`,
`tcRvLate` and `tcRvConcCap`.

### The judge

`judge.sh` requires each case in `PTst/rv_judge.p` to fail on the named
monitor. Each asserts every rendezvous monitor (`cxRvPastCap` all but
`RvGuessCounted`, which its path trips first), so the first bug P reports
is also evidence that no other monitor tripped earlier. Every mutant's
world, with the mutant switched off, passes the same monitors at 300
schedules.

```text
mutRvSecond              caught at schedule 16    <ErrorLog> Assertion Failed: PSpec/rv_safety.p:36:7 the attacker obtained 2 verdicts against code 0 from side 1
mutRvNoCheck             caught at schedule 1     <ErrorLog> Assertion Failed: PSpec/rv_safety.p:53:7 run 101 released the hand-off without a matching confirmation
mutRvReseal              caught at schedule 1     <ErrorLog> Assertion Failed: PSpec/rv_safety.p:55:7 run 101 sealed the hand-off a second time
mutRvAcceptAny           caught at schedule 16    <ErrorLog> Assertion Failed: PSpec/rv_safety.p:91:7 joiner run 201 accepted a hand-off that no holder of its code released on its slot
mutRvClaimReplace        caught at schedule 1     <ErrorLog> Assertion Failed: PSpec/rv_safety.p:105:9 a second claim replaced the holder of slot 101
mutRvOwnSide             caught at schedule 1     <ErrorLog> Assertion Failed: PSpec/rv_safety.p:148:7 slot 101 served side 1 its own message
mutRvNeither             caught at schedule 1     <ErrorLog> Assertion Failed: PSpec/rv_safety.p:139:9 a capability of neither side acted on slot 101 as its opener
mutRvNoExpiry            caught at schedule 1     <ErrorLog> Assertion Failed: PSpec/rv_safety.p:184:7 slot 101 served an operation at 13, after it expired at 12
mutRvStalePlate          caught at schedule 1     <ErrorLog> Assertion Failed: PSpec/rv_safety.p:189:7 slot 102 served a message filed to slot 101, an expired slot of the same nameplate
mutRvCountAll            caught at schedule 1     <ErrorLog> Assertion Failed: PSpec/rv_safety.p:252:9 daemon 1 counted run 101, which ended 1
mutRvJoinerNoCount       caught at schedule 1     <ErrorLog> Assertion Failed: PSpec/rv_safety.p:288:9 joiner run 201 stored m3, saw no m4, and did not count it
mutRvNoCap               caught at schedule 1     <ErrorLog> Assertion Failed: PSpec/rv_safety.p:297:7 daemon 1 started a rendezvous with 3 failures in the window, past the cap
mutRvUnbounded           caught at schedule 1     <ErrorLog> Assertion Failed: PSpec/rv_safety.p:208:9 run 201 outlived its slot: still going at 41, its slot expired at 13
mutRvRefundAny           caught at schedule 1     <ErrorLog> Assertion Failed: PSpec/rv_safety.p:271:7 run 101 gave back its reservation without verifying its peer
mutRvReserveLate         caught at schedule 15    <ErrorLog> Assertion Failed: PSpec/rv_safety.p:420:9 run 201 gave the attacker a failed guess and ended 2 without counting it
mutRvNoAtomic            caught at schedule 9     <ErrorLog> Assertion Failed: PSpec/rv_safety.p:256:9 daemon 1 reserved a failure row for run 105 with 3 in the window, past the cap
mutRvForever             caught at schedule 1     <ErrorLog> PImplementation.RvRunsEnd detected liveness bug in hot state 'Running' at the end of program execution.
cxRvAttInviter           caught at schedule 1     <ErrorLog> Assertion Failed: PSpec/rv_safety.p:420:9 run 201 gave the attacker a failed guess and ended 2 without counting it
cxRvMitm                 caught at schedule 15    <ErrorLog> Assertion Failed: PSpec/rv_safety.p:420:9 run 201 gave the attacker a failed guess and ended 2 without counting it
cxRvAbandon              caught at schedule 1     <ErrorLog> Assertion Failed: PSpec/rv_safety.p:420:9 run 101 gave the attacker a failed guess and ended 2 without counting it
cxRvCrash                caught at schedule 128   <ErrorLog> Assertion Failed: PSpec/rv_safety.p:420:9 run 103 gave the attacker a failed guess and ended 4 without counting it
cxRvPastCap              caught at schedule 2     <ErrorLog> Assertion Failed: PSpec/rv_safety.p:377:7 the attacker obtained 4 failed guesses against daemon 1 inside one window; the bound is 3
cxRvConc                 caught at schedule 121   <ErrorLog> Assertion Failed: PSpec/rv_safety.p:377:7 the attacker obtained 4 failed guesses against daemon 1 inside one window; the bound is 3
```

| Monitor | Case | What it reintroduces | Schedule |
|---|---|---|---|
| 1 `RvGuessPerCode` | `mutRvSecond` | a joiner that steps on every new `m2` the mailbox serves at index 0 while it waits for `m4`, as nothing in `core` forbids | 16 |
| 2 `RvReleaseConfirmed` | `mutRvNoCheck` | the inviter releases without checking `confirm_J` | 1 |
| 2 `RvReleaseConfirmed` | `mutRvReseal` | `m4` sealed again on every send attempt, the shape `send_message` builds its request outside the loop to prevent | 1 |
| 3 `RvAcceptReleased` | `mutRvAcceptAny` | the joiner accepts any well-formed `m4` | 16 |
| 4 `RvFirstClaim` | `mutRvClaimReplace` | a second claim replaces the first | 1 |
| 5 `RvIsolation` | `mutRvOwnSide` | a fetch returns the reader's own messages too | 1 |
| 5 `RvIsolation` | `mutRvNeither` | a capability of neither side acts as the opener | 1 |
| 6 `RvSlotLife` | `mutRvNoExpiry` | send and fetch do not check the expiry, so a slot a silent claimant shortened is served past it until the sweep | 1 |
| 6 `RvSlotLife` | `mutRvStalePlate` | messages keyed by nameplate, so a recycled nameplate brings the old slot's messages | 1 |
| 6 `RvSlotLife` | `mutRvUnbounded` | a run with no deadline that retries a gone slot: after a misheard word the joiner, which has no registry, polls for ever | 1 |
| 7 `RvCounting` | `mutRvCountAll` | `NeverClaimed` and `Stalled` recorded at settle | 1 |
| 7 `RvCounting` | `mutRvJoinerNoCount` | the joiner reports "`m3` stored, no `m4`" as a stall (the addendum's rule) | 1 |
| 7 `RvCounting` | `mutRvNoCap` | `check_failures` skipped | 1 |
| 7 `RvCounting` | `mutRvRefundAny` | a run gives its reservation back however it ends (fail open) | 1 |
| 7 `RvCounting` | `mutRvNoAtomic` | the reservation is not refused at the cap | 9 |
| 7 `RvGuessCounted` | `mutRvReserveLate` | the joiner reserves only once its `m3` is stored, not before it is sent | 15 |
| 7 `RvGuessCounted` | `cxRvMitm`, `cxRvAttInviter`, `cxRvCrash`, `cxRvAbandon` | the count before the reserve design (findings 1 to 4) | 15, 1, 128, 1 |
| 7 `RvGuessBound` | `cxRvPastCap`, `cxRvConc` | the count before the reserve design (finding 4 repeated, finding 5) | 2, 121 |
| 8 `RvRunsEnd` | `mutRvForever` | `mutRvUnbounded`'s world with `RvSlotLife` left out: the joiner polling a gone slot is still going when the clock stops | 1 |
| 8 `RvOutcomes` | (none) | | |

`RvOutcomes` is the one monitor no case breaks on purpose. It is checked
by the four design cases with an honest world and a stated outcome.

`mutRvReserveLate` is the one that pins where the joiner reserves. A
joiner that reserved once the mailbox said `m3` was stored would pass every
world with an honest mailbox; it fails because the mailbox in the middle
holds its verdict from the moment the send reaches it and need only refuse
the send.

### What the model found

The claim. ADR-016 bounds what the rendezvous can test by the failure
count: "A retry after a failure is two more guesses, which is what the
failure count bounds", and its addendum makes the joiner's half explicit:
"the joiner counts a run in which it sent `m3` and received no `m4` as a
confirmation failure", because otherwise "that guess would be free of the
cap". In the code before `dcfc092` (`daemon/pairing.gleam` and
`daemon/api.gleam` as of `fb315f7`), a failure was recorded by
`settle_ending` after the run's close, only for `ConfirmationFailed`, and
the cap was checked when a run started. Five paths let a guess go
uncounted or past the cap. Each is a recall that runs that count
(`reserve` false) and fails `RvGuessCounted` or `RvGuessBound`; each has a
design case that runs the same world under the reserve design and passes.
The model as first drafted already failed on the first, second, fourth and
fifth; the third it excused, because `RvGuessCounted` then let off a run a
restart took, and removing that exception is what exposed it. The TLA+
model reached the same five separately.

1. **The joiner's `m3` send is refused** (`cxRvMitm`, schedule 15;
   control `tcRvMitm`). The mailbox forges `m2` under a candidate code and
   receives the joiner's `m3` in the `RendezvousSend`: it holds the verdict
   (`confirm_J`) before it answers. It answers `Unauthorized`, `Conflict`,
   or nothing until the deadline. `joiner_steps` mapped every error of that
   send to `Stalled` (`send_message(link, slot, second_index, m3, deadline)
   |> result.replace_error(Stalled)`), which was not recorded.
2. **The joiner's wait for `m4` is interfered with, or `m4` is junk**
   (`cxRvAttInviter`, schedule 1, through an honest mailbox;
   control `tcRvAttInviter`). An attacker opens a slot that draws the
   nameplate a late joiner then claims, answers `m1` with an `m2` under a
   candidate, reads the joiner's `m3`, and files a body of the wrong length
   at index 1: `rendezvous.joiner_receive` refuses it as `MalformedMessage`
   before the tag, and `verdict_ending` made that `Stalled`. A message at
   index 2 instead is `Interfered`, which `unanswered` made `Stalled`. The
   mailbox in the middle takes either path without a recycled nameplate,
   and `cxRvMitm` finds both kinds.
3. **A restart between the inviter's close and its record**
   (`cxRvCrash`, schedule 128; control `tcRvCrash`). An attacker
   who overheard the nameplate plays joiner; the inviter's check fails;
   `run_inviter` closes the slot before `settle_ending` records, the close
   waits out a lost call, and the daemon restarts inside it. The run dies
   with its record unmade.
4. **The registry's deadline between the close and the record**
   (`cxRvAbandon`, schedule 1; control `tcRvLate`). The mailbox
   plays joiner and holds the inviter's last wait for `m3`, the attempt
   `weft/poll` makes at the deadline, until just before the call times out,
   so `m3` arrives at about the deadline plus `call_ms` (60 s). The check
   fails and the close starts; the mailbox holds it, and the close's first
   attempt alone runs `call_ms`, so the run is still inside it at the
   deadline plus `run_slack_ms` (95 s), where the registry abandons it as
   `Stalled`, recording nothing. Repeated over four runs in one window
   (`cxRvPastCap`, schedule 2), none is counted, the cap never
   refuses, and the attacker holds four failed guesses against one daemon.
5. **Concurrent runs pass the cap** (`cxRvConc`, schedule 121;
   control `tcRvConcCap`). `check_failures` ran when a code was made, so
   two codes made while the count was two were both admitted, and a mailbox
   playing joiner to both obtained four failed guesses in the window. With
   up to `limits.max_grant_rendezvous` (four) codes open at once on the
   inviter's grant the same argument reaches six, and a joiner's concurrent
   accepts were not limited at all.

Safety of the hand-off was untouched: monitors 1 to 6 hold in every world.
What was lost was the bound across runs. A rendezvous willing to be seen
as a stall had one free guess per run against a joiner, and one against an
inviter whenever it could delay `m3` to the end of the slot.

**The reserve design, as the model checks it.** A row is reserved before
the peer can learn a verdict: by the inviter when `m3` arrives, before
`inviter_release`; by the joiner once `m3` is computed, before it is sent.
The reservation is atomic with the count and refused at the cap, and a
refused one ends the run with no check and no send. Only a verified
success gives the row back: the inviter's check matching, or the joiner's
`m4` opening. Every other ending, a stall, a restart, the registry's
deadline, keeps it. Each finding closes for its own reason: the joiner's
row exists before `m3` leaves it (1 and 2), the inviter's before the check
whose result the attacker learns (3 and 4), and the reservation, not the
start of a run, is what is refused at the cap (5). So the bound
`RvGuessBound` holds in every design case is the cap itself, whatever runs
at once and whatever restarts; before, the best the model could state was
the cap less one plus the runs open at once plus the restarts.

The cost, as the model shows it, is that the reservation is spent by
everything that is not a verified pairing: a stall after `m3` arrived, a
lost `m4`, a restart mid-run, or a joiner's `m3` lost to an honest network
all count, and three of them in a day refuse codes at that endpoint until
the window moves. That is the fail-closed trade, and the model checks only
that it is made, not that it is the right one for an operator.

### What the model does not check

- **The cryptography**, beyond taking the ProVerif model's interface as
  given (above): that a run leaks one test per side, Kemeleon, the timing
  argument and the draft's proof are `docs/formal/crypto.md`'s and the
  ADR's assumptions.
- **An engine that fails.** The model's reserve design was compared with
  `daemon/pairing.gleam` at `dcfc092`: the inviter reserves on `m3` before
  `inviter_release` and releases on a match before `m4` is sent, an `m3`
  that fails before the comparison keeps the row, the joiner reserves
  before the first send of `m3` and releases only when `m4` opens, a
  refusal ends the run `Stalled`, and `settle_ending` records nothing. The
  one thing the model leaves out is the engine failing: the code reads an
  engine that does not answer a reservation as a refusal and ignores a
  failed release (leaving the row counted); the model's engine always
  answers, so both are fail-closed paths it does not exercise.
- **The nameplate's odds.** A blind claim hits one live slot in a thousand
  only with a million nameplates and the mailbox's cap; the model has three
  and no cap, so it checks what happens when a claim hits, not how often.
- **The mailbox's caps** (four live slots per grant, a thousand per
  mailbox, `QuotaExceeded`), body sizes, and the identical-open rule beyond
  a retried open answering the same nameplate.
- **Clock skew** between a daemon and the mailbox.
- **The ticket** and everything after `m4`, which is ADR-009's and its
  ProVerif model's.
- **Liveness under faults.** `RvOutcomes` is asserted only with an honest
  mailbox and a clean network; with faults the model claims only that
  every run ends and that nothing unsafe happens.

### Changing the rendezvous model

- **Drivers** (`daemon/pairing.gleam`): `Judge`, `Messages`, `Lost`,
  `Settle`, `Abandon` and the steps (`Answer1`, `Release`, `Confirm`,
  `Receive`) in `PSrc/rv_daemon.p`. `Lost` is where `unclaimed` and
  `unanswered` live, `Settle` is `settle_ending`, and `Reserve`, `Refund`
  and `Acked` are the reserve design's engine calls.
- **Admission and the count** (`daemon/api.gleam`, the engine): `Start`,
  `Failures` and the `eRvRecord` and `eRvRefund` handlers in `RvDaemon`.
- **The slot** (`mailbox/service.gleam`): `Open`, `Claim`, `SendMsg`,
  `Fetch`, `Close`, `SideOf` and `Purge` in `PSrc/rv_mailbox.p`.
- **A limit** in `core/limits` or `daemon/pairing` changes `RvBase()` in
  `PTst/rv_world.p`, in ten-second units, rounded so the model is never
  more generous than the code.
- **The recalls** keep `reserve` false for good, as `cxRestore` keeps the
  delivery model's pre-fix handling: they document the five paths and must
  keep failing.

## Changing the model when the protocol changes

Change the model in the same change as the protocol, and run both scripts.

- **Outbox, scheduler, retransmit** (`daemon/scheduler.gleam`,
  `daemon/store.gleam` outbox, `core/retransmit.gleam`,
  `core/retention.gleam`): `CommitRow`, `SendRow`, `OnAppendResp`,
  `RecordStored`, `Schedulable` and `Retransmit` in `PSrc/daemon.p`.
- **Inbound path** (`daemon/engine.gleam` `handle_envelope` and `receive`,
  `core/relationship.gleam` `receive`, `resend_receipt`,
  `store_application`, the ADR-010 quarantine): `Process`,
  `ResendReceipt`, `OnReceipt` and `OnApplication`.
- **Fetcher** (`daemon/fetcher.gleam`): `StartRound`, `OnAckResp`,
  `OnFetchResp`, `Backoff`.
- **Mailbox** (`mailbox/service.gleam`, `mailbox/store.gleam`,
  `mailbox/sql/envelopes.sql`): `Append`, `AckAll`, `Sweep`, `Serve` and
  the faults in `Faults` in `PSrc/mailbox.p`.
- **A new ruling** becomes a `tCfg` flag that is true in `Base()`
  (`PTst/world.p`), a recall in `PTst/judge.p` with the flag off and one
  generic fault, a control in `PTst/design.p`, and lines in both scripts.
- **A new rule worth guarding** becomes a monitor in `PSpec/`, added to the
  `assert` list of every test case, with a mutant in `PTst/judge.p` that
  breaks it. A monitor no mutant trips is not evidence of anything.
- **Test case names** are matched by prefix (`p check -tc`), so no name may
  be a prefix of another.
