# DST plan

The plan of record for the deterministic simulation test of the real
shell: two client daemons and a mailbox, run in one VM against a simulated
network, clock, timers and store faults driven by a seed. The evidence for
it is `docs/review/2026-11-01-dst-audit.md`; the method is the `/dst` skill
(neutrino header-sync DST, lightninglabs/neutrino PR 415).

## Rulings

Made by the owner on 2026-11-01, after the audit.

- **The full plan.** Every item below, judged at the end by blind recall,
  mutation score, coverage and an independent review.
- **Exact replay from the start.** Every cross-actor ask and tell in the
  daemon and the mailbox goes through an interception seam the runner
  owns, so a seed replays bit for bit. A double run of every corpus seed
  compares full snapshots and must match exactly.
- **Repeated message ids are deduplicated, and poison envelopes are
  quarantined.** A message id an authenticated peer already used is
  ignored (no second delivery; the envelope is still processed and
  acknowledged). An envelope that fails to process a bounded number of
  times is recorded, dropped and acknowledged, so one envelope cannot
  block its queue. Both are visible to the operator.
- **Clock skew: sender slack and a retryable refusal.** A sender's default
  retention deadline sits a margin below the mailbox's maximum, and
  `BadDeadline` is retried with a shortened deadline rather than failing
  the row. The mailbox stays strict.

The two production fixes are made *after* the harness has found the bugs
they address blind, so the recall table can count them.

## Items

1. **Store and engine fault seams.** `store.transaction` can fail before
   writing or after committing (an ambiguous commit); the engine can fail a
   job before applying it or after (an ask that applies and then errors).
   Nil by default.
2. **Determinism seams.** A timer source on every weft actor and state
   machine (weft's `with_timer_source`), a timer source for weft run
   deadlines (a weft extension), an injected clock for every `poll`, the
   long-poll wait, the dialer, the database location, and the mail
   interception seam for exact replay. Nil or wall clock by default; a
   test starts each node with the defaults.
3. **A deterministic suite** for the harness only, in a package production
   never depends on (spec §13.3).
4. **The shell DST** in `packages/sim`: the real daemon and mailbox trees,
   a simulated network into the real `mailbox/node.handle`, in-memory
   SQLite that keeps full SQL strictness, a virtual timer wheel, the
   runner owning the event loop, seeds as a mode byte, a fault mask and
   ops, and every corpus seed run twice.
5. **Faults** at production boundaries: ambiguous commits, asks that apply
   then error, network drop, apply-then-lose, delay and reorder, mailbox
   down, byzantine responses, clock skew per node, byzantine authenticated
   peers, operator inputs at and past the limits, restart churn.
6. **The oracle**: safety invariants after every event, liveness after a
   heal phase that only turns faults off and lets time run, and narrow,
   counted excuses for known policy gaps.
7. **The core simulation**: a faster fake hash, a seeded generator, swarm
   seeds with a fault mask, and a heal phase that matches production
   (stop at stored, mailbox tombstones).
8. **CI**: `make check` on every push, and a nightly swarm.
9. **Judges**: blind recall of the known fixes, mutation score, coverage,
   and an independent review of the harness.
10. **The architecture doc** for the harness.

## Known fixes for blind recall

From the audit: implicit accept (42d4f6f), stale session after send,
the processed id-and-digest rule, the scheduler's per-batch claims and
held rows (3035697), the carrier re-bootstrap (3035697), the description
bound (42d4f6f), and expired-message payloads (42d4f6f). The
hypotheses H1 (clock skew) and H2 (repeated ids) join the table once the
harness finds them.

## Spoken codes (ADR-016)

Added after the ten items, to bring pairing by spoken code under the same
harness. Nothing about the method changed; what it needed:

- **Ops**, appended to the op table so every corpus byte keeps its meaning
  (`seed.op_count` 21 to 26): an operator who reads a code out
  (`CodeInvite`), one who enters it exactly or with one word misheard
  (`CodeAccept`), a stranger who claims a live nameplate and either guesses
  or walks away (`Stranger`), and an engine fault on the two rendezvous
  jobs. The runner hands a code across as it hands invitation files
  across.
- **One production seam**: the mailbox's nameplate draw read the system's
  randomness, so a seed could not replay. `mailbox/node.Config.random`
  (production `None`, the system CSPRNG) now carries the seed's.
- **The fake ML-KEM** made keys of repeated random bytes, which Kemeleon
  refuses (a coefficient of 3329 or more), so honest runs would have
  failed for the harness's reason. Its keys are now well-formed FIPS 203
  keys, and encapsulation depends on the whole key, so a misheard word
  fails OQUAKE's agreement as ML-KEM's implicit rejection would, not only
  CPace's (`test/sim/suite_test.gleam`).
- **Properties.** Safety, on the wire: `code_cap`, `one_body_per_index`
  (so `m4` is released at most once), `m4_gated` and `first_claim_stands`.
  Safety, in the store: `code_contact` and `guess_bound`, and after the
  heal the counting rule's `failure_counted`, `honest_uncounted` and
  `failures_kept`. Liveness: `code_paired` and `code_misheard`, with the
  counted excuse `code_run_faulted` for a run a fault touched.
- **Mutation.** Each wire and store property was shown to catch a one-line
  mutant in production code on a named seed (the package's `CLAUDE.md`
  and the change's report list them).

## Published names (ADR-017)

Added after spoken codes. This is the exit criterion that the plan set:
"the sim runs an intro request under faults; oracle: no redeem before
approval, none past the deadline." The method is the same:

- **Ops**, at the end of the table (`seed.op_count` 26 to 38), for both
  sides' operators, for time and clocks, and for faults. The faults aim at
  one job, at one kind of exchange, or at one point in the middle of an
  attempt. An op that names something that is not there acts on what is.
- **No production change.** `config.adjust_resolver` already let a test
  change the root anchors. The mailbox has no setting for a queue's
  difficulty, so a trigger in the simulated database sets it. The daemon's
  own tests change the same column.
- **Real evidence.** An operator supplies an RFC 9102 chain with real
  Ed25519 signatures, and production's verifier checks it against the
  simulation's anchor. An approval of a change is the text that a daemon
  showed.
- **Time.** A deadline is 23 hours away, so the machines can sleep. Every
  wall clock moves and no timer fires. Time never moves back, not even in
  the heal.
- **Order.** Several attempts can start in one step, so each is named by
  what its first parcel carries.
- **Properties.** There are 18 safety checks on the wire and the stores, and
  5 liveness checks after the heal. `sim/intro_ledger`'s module doc has the
  exact rule of each. A request that is far enough from its deadline that
  no wrong clock can have ended it must finish. One that is past its
  deadline must end.
- **Coverage.** A run counts what it reached. The swarm prints the totals,
  and the corpus test requires each group of seeds to cover its part.
- **Mutation.** `docs/architecture/sim.md` has the results. The unscripted
  swarm ran first, and the fixed seeds were counted apart.
