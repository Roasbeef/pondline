-------------------------- MODULE RendezvousGuess --------------------------
(***************************************************************************)
(* A model of one daemon's durable count of failed spoken-code             *)
(* confirmations (ADR-016), against a hostile rendezvous mailbox, with     *)
(* crashes and the pairing registry's deadline at every step boundary.     *)
(*                                                                         *)
(* The daemon runs pairing runs, each as inviter (`run_inviter`,           *)
(* packages/daemon/src/daemon/pairing.gleam) or as joiner (`run_joiner`),  *)
(* one network or store call per step. The mailbox is the attacker: it     *)
(* answers every fetch and send as it likes, so each await can end with    *)
(* the peer's message, with the slot gone (`Gone`, `TimedOut`) or with     *)
(* nonsense (`Interfered`), and each send can be acknowledged or not,      *)
(* whatever the mailbox did with its bytes. The store's                    *)
(* `rendezvous_failures` table is the only durable state; a crash ends     *)
(* every live run and keeps the table.                                     *)
(*                                                                         *)
(* A guess is the attacker learning, from something the daemon sent, how   *)
(* the daemon judged a candidate code:                                     *)
(*   - against the inviter, the request that follows its check of          *)
(*     `confirm_J` (`inviter_release`): `m4` on a match, its own close on  *)
(*     a mismatch;                                                         *)
(*   - against the joiner, `m3` itself, which carries `confirm_J` and so   *)
(*     lets a mailbox that chose `m2` test its candidate offline (ADR-016, *)
(*     second addendum). It reaches the mailbox in the `RendezvousSend`    *)
(*     request, whatever the mailbox answers.                              *)
(* A close the registry makes for an abandoned run (`clean_up`) is not a   *)
(* guess: it follows every verdict alike.                                  *)
(*                                                                         *)
(* Switches:                                                               *)
(*   RecordMode  = "reserve"  the design: a run reserves its row in one    *)
(*                            engine transaction (prune, count, refuse at  *)
(*                            the cap, insert) before the guess can leave, *)
(*                            and gives it back only on verified success   *)
(*               = "code"     the code before the fix: the inviter closes  *)
(*                            and then records; the joiner records at the  *)
(*                            end, only after an acknowledged `m3` send    *)
(*                            and a Gone or TimedOut `m4` wait, or an `m4` *)
(*                            that did not open (recall configurations)    *)
(*   ReserveMode = "atomic"   the reservation is one transaction           *)
(*               = "split"    it counts in one step and inserts in the     *)
(*                            next (mutant)                                *)
(*   RefundMode  = "verified" the row goes back only when the match is     *)
(*                            verified: the inviter's check passed, or the *)
(*                            joiner's `m4` opened                         *)
(*               = "any"      a run that has shown its guess gives the row *)
(*                            back whatever the verdict (mutant)           *)
(*               = "never"    the row is never given back (mutant)         *)
(*   StepMode    = "first"    each step runs on the first message at its   *)
(*                            index only (`await_message`, `first_at`)     *)
(*               = "any"      a later message at a stepped index is        *)
(*                            stepped on again (mutant)                    *)
(*   SendFaults  = "any"      a send may go unacknowledged                 *)
(*               = "none"     every send is acknowledged                   *)
(***************************************************************************)
EXTENDS Integers, FiniteSets, TLC

CONSTANTS
    Roles,        \* Which sides the daemon plays: a subset of {"inviter", "joiner"}.
    MaxRuns,      \* Runs the operator starts, in all.
    Parallel,     \* Runs alive at once.
    MaxFailures,  \* `limits.max_rendezvous_failures`.
    Window,       \* `limits.rendezvous_failure_window_seconds`, in ticks.
    MaxTime,      \* The last tick.
    MaxCrashes,   \* Budget of daemon crashes.
    MaxAbandons,  \* Budget of registry deadlines that cut off an inviter run.
    GuessLimit,   \* The bound `GuessBound` checks.
    RecordMode,   \* "reserve" | "code"
    ReserveMode,  \* "atomic" | "split"
    RefundMode,   \* "verified" | "any" | "never"
    StepMode,     \* "first" | "any"
    SendFaults    \* "any" | "none"

ASSUME RecordMode \in {"reserve", "code"}
ASSUME ReserveMode \in {"atomic", "split"}
ASSUME RefundMode \in {"verified", "any", "never"}
ASSUME StepMode \in {"first", "any"}
ASSUME SendFaults \in {"any", "none"}
ASSUME Roles \subseteq {"inviter", "joiner"} /\ Roles # {}

Runs == 1..MaxRuns
Times == 0..MaxTime

\* How a run ended. "dead" is a run a crash or the registry's deadline cut
\* off; it does nothing more.
Ended == {"refused", "never_claimed", "stalled", "failed", "paired", "dead"}

InviterPcs == {"i_wait1", "i_answer", "i_wait3", "i_reserve", "i_insert",
               "i_release", "i_refund", "i_send4", "i_close", "i_record"}
JoinerPcs == {"j_join", "j_wait2", "j_confirm", "j_reserve", "j_insert",
              "j_send3", "j_wait4", "j_receive", "j_refund", "j_record"}
Pcs == {"unstarted"} \cup Ended \cup InviterPcs \cup JoinerPcs

VARIABLES
    now,       \* The clock, in ticks.
    failsAt,   \* The store: how many failure rows carry each time.
    run,       \* Each run's role, step, and what it has shown and recorded.
    crashes,
    abandons

vars == <<now, failsAt, run, crashes, abandons>>

RECURSIVE SumOver(_, _)
SumOver(f, S) ==
    IF S = {} THEN 0
    ELSE LET t == CHOOSE x \in S : TRUE IN f[t] + SumOver(f, S \ {t})

\* A row counts while its time is after now - Window, as
\* `RendezvousFailureCount` reads it.
InWindow(t) == t > now - Window
Counted == SumOver(failsAt, {t \in Times : InWindow(t)})

\* Prune what has left the window and insert one row at now, in one
\* transaction, as `record_rendezvous_failure` does.
Recorded == [t \in Times |->
                IF ~InWindow(t) THEN 0
                ELSE IF t = now THEN failsAt[t] + 1 ELSE failsAt[t]]

Alive(r) == run[r].pc \notin Ended \cup {"unstarted"}
AliveCount == Cardinality({r \in Runs : Alive(r)})

\* The time a run's guess counts from: whichever came first, its row or the
\* attacker's sight of its verdict.
Stamp(r) == IF run[r].stamp = -1 THEN now ELSE run[r].stamp

Init ==
    /\ now = 0
    /\ failsAt = [t \in Times |-> 0]
    /\ run = [r \in Runs |->
                [role |-> "none", pc |-> "unstarted", observed |-> FALSE,
                 counted |-> FALSE, verdict |-> "none", stamp |-> -1,
                 row |-> -1, steps |-> <<0, 0>>]]
    /\ crashes = 0
    /\ abandons = 0

\* A run that has ended keeps only what the properties read of it: whether
\* it showed a verdict, the verdict, its row and when its guess counts. Its
\* role and its steps are dropped, so the ended runs of two histories that
\* differ only there are one state.
Norm(rec) ==
    IF rec.pc \in Ended
    THEN [rec EXCEPT !.role = "none", !.steps = <<0, 0>>]
    ELSE rec

Put(f) == run' = [q \in Runs |-> Norm(f[q])]

Go(r, pc) == Put([run EXCEPT ![r].pc = pc])

\* A step that is a guess: the attacker now holds a verdict-bearing request.
Observe(r, pc) ==
    Put([run EXCEPT ![r].pc = pc, ![r].observed = TRUE,
                    ![r].stamp = Stamp(r)])

\* A step that writes the run's failure row.
Record(r, pc) ==
    /\ failsAt' = Recorded
    /\ Put([run EXCEPT ![r].pc = pc, ![r].counted = TRUE,
                       ![r].stamp = Stamp(r), ![r].row = now])

\* The run gives its row back, deleting it by its seq; a row the prune has
\* already taken deletes nothing.
Refund(r, pc) ==
    /\ failsAt' = IF run[r].counted /\ failsAt[run[r].row] > 0
                  THEN [failsAt EXCEPT ![run[r].row] = @ - 1] ELSE failsAt
    /\ Put([run EXCEPT ![r].pc = pc, ![r].counted = FALSE])

Step(r, i) == [run[r].steps EXCEPT ![i] = @ + 1]

SendOutcomes == IF SendFaults = "any" THEN {"sent", "lost"} ELSE {"sent"}

(***************************************************************************)
(* The operator starts a run. `check_failures` reads the count once,       *)
(* before the slot is opened or claimed, and refuses at `MaxFailures`. In  *)
(* the design it is only an early refusal; the reservation is the gate.    *)
(* Runs start in index order.                                              *)
(***************************************************************************)
Start(r) ==
    /\ run[r].pc = "unstarted"
    /\ \A q \in 1..(r - 1) : run[q].pc # "unstarted"
    /\ AliveCount < Parallel
    /\ \E role \in Roles :
        Put([run EXCEPT ![r].role = role,
                        ![r].pc = IF Counted >= MaxFailures THEN "refused"
                                  ELSE IF role = "inviter" THEN "i_wait1"
                                  ELSE "j_join"])
    /\ UNCHANGED <<now, failsAt, crashes, abandons>>

(***************************************************************************)
(* The reservation, shared by both sides. One engine transaction prunes    *)
(* the window, counts the endpoint's rows, refuses at the cap and inserts  *)
(* a row; a refusal or an engine error ends the run `Stalled` before the   *)
(* guess can leave. The "split" mutant counts in one step and inserts in   *)
(* the next, so two runs can both pass the count.                          *)
(***************************************************************************)
Reserve(r, at, next, insert) ==
    /\ run[r].pc = at
    /\ \E err \in BOOLEAN :
        IF err \/ Counted >= MaxFailures
        THEN Go(r, "stalled") /\ UNCHANGED failsAt
        ELSE IF ReserveMode = "atomic"
        THEN Record(r, next)
        ELSE Go(r, insert) /\ UNCHANGED failsAt
    /\ UNCHANGED <<now, crashes, abandons>>

\* The mutant's second half: the insert, with no count.
Insert(r, at, next) ==
    /\ run[r].pc = at
    /\ Record(r, next)
    /\ UNCHANGED <<now, crashes, abandons>>

(***************************************************************************)
(* The inviter, `inviter_steps`.                                           *)
(***************************************************************************)

\* `await_message` for m1: a slot gone first was never claimed
\* (`unclaimed`).
InviterM1(r) ==
    /\ run[r].pc = "i_wait1"
    /\ \E pc \in {"i_answer", "never_claimed", "stalled"} : Go(r, pc)
    /\ UNCHANGED <<now, failsAt, crashes, abandons>>

\* `inviter_answer` on the first m1, then `send_message` of m2.
InviterAnswer(r) ==
    /\ run[r].pc = "i_answer"
    /\ \E out \in SendOutcomes \cup {"malformed"} :
        Put([run EXCEPT ![r].steps = Step(r, 1),
                        ![r].pc = IF out = "sent" THEN "i_wait3"
                                  ELSE "stalled"])
    /\ UNCHANGED <<now, failsAt, crashes, abandons>>

\* `await_message` for m3: every loss here is a stall. In the design the
\* first m3 is followed by the reservation, before any check.
InviterM3(r) ==
    /\ run[r].pc = "i_wait3"
    /\ \E got \in BOOLEAN :
        Go(r, IF ~got THEN "stalled"
              ELSE IF RecordMode = "reserve" THEN "i_reserve"
              ELSE "i_release")
    /\ UNCHANGED <<now, failsAt, crashes, abandons>>

InviterReserve(r) == Reserve(r, "i_reserve", "i_release", "i_insert")
InviterInsert(r) == Insert(r, "i_insert", "i_release")

\* `inviter_release`, the gate, on the first m3. A match gives the row back
\* and then sends m4; a mismatch keeps the row, which is the count, and
\* closes; a malformed m3 is a stall and keeps the row too.
InviterRelease(r) ==
    /\ run[r].pc = "i_release"
    /\ \E v \in {"ok", "fail", "malformed"} :
        Put([run EXCEPT ![r].steps = Step(r, 2),
                        ![r].verdict = IF v = "malformed" THEN "none" ELSE v,
                        ![r].pc = CASE v = "malformed" -> "stalled"
                                    [] v = "ok" /\ RecordMode = "reserve"
                                         /\ RefundMode # "never" -> "i_refund"
                                    [] v = "ok" -> "i_send4"
                                    [] OTHER -> "i_close"])
    /\ UNCHANGED <<now, failsAt, crashes, abandons>>

\* The design's refund on a verified match, before m4 leaves.
InviterRefund(r) ==
    /\ run[r].pc = "i_refund"
    /\ Refund(r, "i_send4")
    /\ UNCHANGED <<now, crashes, abandons>>

\* `send_message` of m4. Its bytes reach the mailbox: the match is shown.
InviterSend4(r) ==
    /\ run[r].pc = "i_send4"
    /\ Observe(r, "paired")
    /\ UNCHANGED <<now, failsAt, crashes, abandons>>

\* `close` after a failed check: the request that shows the mismatch. Before
\* the fix the record came after it.
InviterClose(r) ==
    /\ run[r].pc = "i_close"
    /\ Observe(r, IF RecordMode = "code" THEN "i_record" ELSE "failed")
    /\ UNCHANGED <<now, failsAt, crashes, abandons>>

\* Before the fix: `settle_ending` and `record_failure`, after the close.
InviterRecord(r) ==
    /\ run[r].pc = "i_record"
    /\ Record(r, "failed")
    /\ UNCHANGED <<now, crashes, abandons>>

(***************************************************************************)
(* The joiner, `joiner_steps`.                                             *)
(***************************************************************************)

\* `join` and `send_message` of m1, after the claim.
JoinerJoin(r) ==
    /\ run[r].pc = "j_join"
    /\ \E out \in SendOutcomes \cup {"refused"} :
        Go(r, CASE out = "sent" -> "j_wait2"
                [] out = "refused" -> "refused"
                [] OTHER -> "stalled")
    /\ UNCHANGED <<now, failsAt, crashes, abandons>>

\* `await_message` for m2.
JoinerM2(r) ==
    /\ run[r].pc = "j_wait2"
    /\ \E pc \in {"j_confirm", "stalled"} : Go(r, pc)
    /\ UNCHANGED <<now, failsAt, crashes, abandons>>

\* `joiner_confirm` on the first m2. In the design m3 is computed and the
\* reservation follows, before the first send attempt.
JoinerConfirm(r) ==
    /\ run[r].pc = "j_confirm"
    /\ \E ok \in BOOLEAN :
        Put([run EXCEPT ![r].steps = Step(r, 1),
                        ![r].pc = IF ~ok THEN "stalled"
                                  ELSE IF RecordMode = "reserve" THEN "j_reserve"
                                  ELSE "j_send3"])
    /\ UNCHANGED <<now, failsAt, crashes, abandons>>

JoinerReserve(r) == Reserve(r, "j_reserve", "j_send3", "j_insert")
JoinerInsert(r) == Insert(r, "j_insert", "j_send3")

\* `send_message` of m3. The mailbox has m3 once the request reaches it, so
\* this is the joiner's guess whatever the answer. Before the fix, an answer
\* other than `RendezvousSent` was `Stalled` and uncounted.
JoinerSend3(r) ==
    /\ run[r].pc = "j_send3"
    /\ \E out \in SendOutcomes :
        Observe(r, IF out = "sent" THEN "j_wait4" ELSE "stalled")
    /\ UNCHANGED <<now, failsAt, crashes, abandons>>

\* `await_message` for m4: Gone or TimedOut is a failed confirmation
\* (`unanswered`), Interfered a stall. Before the fix only the first was
\* recorded; in the design every one of them keeps the row.
JoinerM4(r) ==
    /\ run[r].pc = "j_wait4"
    /\ \E out \in {"m4", "gone", "interfered"} :
        Go(r, CASE out = "m4" -> "j_receive"
                [] out = "interfered" -> "stalled"
                [] RecordMode = "code" -> "j_record"
                [] OTHER -> "failed")
    /\ UNCHANGED <<now, failsAt, crashes, abandons>>

\* `joiner_receive` on the first m4. An m4 that opens is the verified
\* match, and in the design the one ending that gives the row back.
JoinerReceive(r) ==
    /\ run[r].pc = "j_receive"
    /\ \E v \in {"ok", "fail"} :
        Put([run EXCEPT ![r].steps = Step(r, 2),
                        ![r].verdict = v,
                        ![r].pc = CASE v = "fail" /\ RecordMode = "code" -> "j_record"
                                    [] v = "fail" -> "failed"
                                    [] RecordMode = "code" -> "paired"
                                    [] RefundMode = "never" -> "paired"
                                    [] OTHER -> "j_refund"])
    /\ UNCHANGED <<now, failsAt, crashes, abandons>>

JoinerRefund(r) ==
    /\ run[r].pc = "j_refund"
    /\ Refund(r, "paired")
    /\ UNCHANGED <<now, crashes, abandons>>

\* Before the fix: `settle_ending` and `record_failure`, at the end.
JoinerRecord(r) ==
    /\ run[r].pc = "j_record"
    /\ Record(r, "failed")
    /\ UNCHANGED <<now, crashes, abandons>>

(***************************************************************************)
(* Mutants, faults and the environment.                                    *)
(***************************************************************************)

\* The "any" refund mutant: a run that has shown its guess gives its row
\* back on its way out, whatever the verdict.
RefundAny(r) ==
    /\ RefundMode = "any"
    /\ Alive(r)
    /\ run[r].observed
    /\ run[r].counted
    /\ Refund(r, run[r].pc)
    /\ UNCHANGED <<now, crashes, abandons>>

\* The step mutant: the mailbox serves another message at an index already
\* stepped on, and the driver steps again.
Restep(r) ==
    /\ StepMode = "any"
    /\ Alive(r)
    /\ \E i \in {1, 2} :
        /\ run[r].steps[i] = 1
        /\ Put([run EXCEPT ![r].steps = Step(r, i)])
    /\ UNCHANGED <<now, failsAt, crashes, abandons>>

\* A daemon crash and restart: every live run is gone, the store stays.
Crash ==
    /\ crashes < MaxCrashes
    /\ \E r \in Runs : Alive(r)
    /\ crashes' = crashes + 1
    /\ Put([r \in Runs |-> IF Alive(r) THEN [run[r] EXCEPT !.pc = "dead"]
                           ELSE run[r]])
    /\ UNCHANGED <<now, failsAt, abandons>>

\* The registry's `weft` deadline (`launch`) cuts off an inviter run;
\* `settle` ends it `Stalled` and `clean_up` closes its slot, and nothing
\* records. A mailbox that holds its answers decides where in the run the
\* deadline lands.
Abandon(r) ==
    /\ abandons < MaxAbandons
    /\ Alive(r)
    /\ run[r].role = "inviter"
    /\ abandons' = abandons + 1
    /\ Go(r, "dead")
    /\ UNCHANGED <<now, failsAt, crashes>>

Tick ==
    /\ now < MaxTime
    /\ now' = now + 1
    /\ UNCHANGED <<failsAt, run, crashes, abandons>>

\* Every run has ended and the clock has stopped: the behaviour is over.
Terminating ==
    /\ \A r \in Runs : run[r].pc \in Ended
    /\ now = MaxTime
    /\ UNCHANGED vars

Next ==
    \/ \E r \in Runs :
        \/ Start(r)
        \/ InviterM1(r) \/ InviterAnswer(r) \/ InviterM3(r)
        \/ InviterReserve(r) \/ InviterInsert(r) \/ InviterRelease(r)
        \/ InviterRefund(r) \/ InviterSend4(r) \/ InviterClose(r)
        \/ InviterRecord(r)
        \/ JoinerJoin(r) \/ JoinerM2(r) \/ JoinerConfirm(r)
        \/ JoinerReserve(r) \/ JoinerInsert(r) \/ JoinerSend3(r)
        \/ JoinerM4(r) \/ JoinerReceive(r) \/ JoinerRefund(r)
        \/ JoinerRecord(r)
        \/ RefundAny(r) \/ Restep(r) \/ Abandon(r)
    \/ Crash
    \/ Tick
    \/ Terminating

Spec == Init /\ [][Next]_vars

(***************************************************************************)
(* Properties.                                                             *)
(***************************************************************************)

TypeOK ==
    /\ now \in Times
    /\ failsAt \in [Times -> 0..MaxRuns]
    /\ \A r \in Runs :
        /\ run[r].pc \in Pcs
        /\ run[r].role \in {"none", "inviter", "joiner"}
        /\ run[r].observed \in BOOLEAN
        /\ run[r].counted \in BOOLEAN
        /\ run[r].verdict \in {"none", "ok", "fail"}
        /\ run[r].row \in {-1} \cup Times
        /\ run[r].steps \in [{1, 2} -> 0..2]
    /\ crashes \in 0..MaxCrashes
    /\ abandons \in 0..MaxAbandons

\* A guess is never free: a run that has shown the attacker a verdict, and
\* did not pair, has a failure row by the time it can do nothing more.
GuessCounted ==
    \A r \in Runs :
        (run[r].pc \in Ended /\ run[r].observed /\ run[r].verdict # "ok")
            => run[r].counted

\* An honest run that pairs leaves no row behind, and the store holds
\* exactly the rows the runs say they hold.
PairedLeavesNoRow ==
    /\ \A r \in Runs : run[r].pc = "paired" => ~run[r].counted
    /\ \A t \in Times :
        InWindow(t) =>
            failsAt[t] = Cardinality({r \in Runs : run[r].counted
                                                 /\ run[r].row = t})

\* Each step runs on the first message at its index, once.
OneStepPerIndex ==
    \A r \in Runs : \A i \in {1, 2} : run[r].steps[i] <= 1

\* The guesses the attacker holds from inside the window.
Guesses == {r \in Runs : run[r].observed /\ run[r].verdict # "ok"
                         /\ InWindow(run[r].stamp)}

GuessBound == Cardinality(Guesses) <= GuessLimit
=============================================================================
