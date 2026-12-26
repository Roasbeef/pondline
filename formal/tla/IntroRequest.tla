---------------------------- MODULE IntroRequest ----------------------------
(***************************************************************************)
(* A model of the named party's side of ADR-017: how a daemon receives,    *)
(* approves and redeems the requests that strangers send to its name.      *)
(*                                                                         *)
(* The durable state is what daemon.db holds: the request rows, the floor, *)
(* whether the name is in use, and the contacts. One engine job is one     *)
(* step, because the engine is one actor that commits at most one          *)
(* transaction in each job (`engine.run` and `engine.answer`). A crash     *)
(* therefore falls before a job or after it, never inside it.              *)
(*                                                                         *)
(* A redemption attempt is several steps, as `redeemer.attempt` is: ask    *)
(* the engine for the ticket, write `GetBlob`, get an answer, and ask the  *)
(* engine to commit or judge the result. Its two requests to the engine    *)
(* wait in `jobs`, the engine's mailbox. They can run after their caller   *)
(* has stopped waiting (`engine.call_timeout_ms`) or has died. Every other *)
(* request to the engine is one step. Running such a request late, or      *)
(* losing its answer, is the same as another order of these steps.         *)
(*                                                                         *)
(* The requester, its mailbox and the intro mailbox are the attacker. The  *)
(* intro mailbox may serve any copy at any time, also after its Ack. The   *)
(* requester's mailbox may give any answer. The clock may take any value   *)
(* at any time. Two copies with one locator are two seals of one ticket    *)
(* with different deadlines, which only a requester that builds its own    *)
(* requests would send (`engine.keep_longer`).                             *)
(*                                                                         *)
(* `Mutant` breaks one rule at a time. "none" is the code.                 *)
(***************************************************************************)
EXTENDS Integers, FiniteSets, Sequences

CONSTANTS
    Copies,      \* What strangers sealed: pairs of a locator and a deadline.
    Slip,        \* How long an invitation outlives its last sealed deadline.
                 \* It can be `Earlier`, an invitation that ends first.
    MaxTime,     \* The last clock value.
    Ahead,       \* Invitation window plus slack, `intro.is_timely`.
    Grace,       \* The invitation window again, in `intro.judge`.
    MaxPending,  \* `limits.max_pending_intro_requests`.
    Auto,        \* Whether the name approves by itself (`AutoApprove`).
    Replays,     \* Whether the intro mailbox may serve a copy after its Ack.
    Hand,        \* Whether an operator may also accept a ticket by hand.
    Attempts,    \* Attempt slots.
    MaxJobs,     \* The most attempt requests in the engine's mailbox.
    Orphans,     \* Whether a restart lets old attempts run on for a moment.
    Budget,      \* Faults and clock set-backs allowed, or `NoLimit`.
    Ticking,     \* Whether the clock must move forward (fairness only).
    Mutant       \* The rule that is broken, or "none".

\* Values for `Copies`, chosen in each configuration with `<-`.
OneCopy == {<<"a", 3>>}
OneEarly == {<<"a", 1>>}
OneAndJunk == {<<"a", 3>>, <<"junk", 1>>}
TwoRequests == {<<"a", 1>>, <<"b", 2>>}
TwoSeals == {<<"a", 1>>, <<"a", 3>>}

\* The value of `Budget` that allows any number of faults and set-backs.
NoLimit == -1

\* The value of `Slip` for an invitation that expires first. A configuration
\* file cannot hold a negative number.
Earlier == -1

\* Bytes that no key this daemon holds will open (`intro.open`).
Junk == {c \in Copies : c[1] = "junk"}
Locs == {c[1] : c \in Copies \ Junk}

Max(S) == CHOOSE x \in S : \A y \in S : y <= x

\* The invitation's own `expires_at`. An honest requester uses one deadline
\* for it and for the seal (`store.start_intro_send`), which is `Slip` = 0.
Expires(l) == Max({c[2] : c \in {d \in Copies \ Junk : d[1] = l}}) + Slip

Times == 0..MaxTime
Final == {"redeemed", "failed", "declined", "expired"}
States == Final \cup {"none", "pending", "approved"}

\* Each insert is given a new identifier (`intro.Request`), which is what
\* commands and attempts use. A locator's identifiers are its generations.
\* No copy can be stored twice, so there are never more generations than
\* copies. The one extra lets a mutant show that it broke this.
Gens == 0..(Cardinality(Copies) + 1)

NoRow == [st |-> "none", dl |-> 0, keep |-> 0]
Idle == [pc |-> "idle", loc |-> "", gen |-> 0, orphan |-> FALSE]

\* What an attempt reports. "good" carries an invitation file. "final",
\* "doubtful" and "unreached" are the classes of `redemption.trouble`. A
\* file that does not decode at the engine is also "final".
Troubles == {"final", "doubtful", "unreached"}

VARIABLES
    clock,
    floor,     \* `intro_floor`: the latest deadline any deleted row kept.
    row,       \* `intro_requests`, by locator.
    gen,       \* How many times each locator was inserted.
    name,      \* "live" or "removing".
    open,      \* Open contacts from each locator's invitation.
    held,      \* The copies the intro mailbox holds.
    batch,     \* The fetched copies that a fetch round has yet to handle.
    settled,   \* The copies this round may acknowledge.
    att,       \* The attempts, with the newest redeemer's and any orphans.
    jobs,      \* The engine's mailbox, in order.
    used,      \* How much of `Budget` is spent.
    \* History, which no step reads.
    accepted,  \* Copies that were stored or recognised in time.
    refused,   \* Copies dropped because their deadline was not timely.
    passed,    \* Those of them that were repeats of a row still held.
    acked,     \* Copies that an Ack was sent for.
    made,      \* Contacts that redeeming the locator's current row made.
    consent,   \* Requests their operator approved, or that its policy did.
    ever,      \* Requests that were approved in a commit.
    repeats    \* Whether something stored was fetched and settled again.

seen == <<accepted, refused, passed>>
durable == <<floor, row, gen, name, open, seen, made, consent, ever,
             repeats>>
fetching == <<held, batch, settled, acked>>
working == <<att, jobs>>
vars == <<clock, durable, fetching, working, used>>

Init ==
    /\ clock \in Times
    /\ floor = 0
    /\ row = [l \in Locs |-> NoRow]
    /\ gen = [l \in Locs |-> 0]
    /\ name = "live"
    /\ open = [l \in Locs |-> 0]
    /\ held = {}
    /\ batch = {}
    /\ settled = {}
    /\ att = [a \in Attempts |-> Idle]
    /\ jobs = <<>>
    /\ used = 0
    /\ accepted = {}
    /\ refused = {}
    /\ passed = {}
    /\ acked = {}
    /\ made = [l \in Locs |-> 0]
    /\ consent = {}
    /\ ever = {}
    /\ repeats = FALSE

\* A fault or a clock set-back, which spends `Budget` where there is one.
Spend == IF Budget = NoLimit THEN used' = used
         ELSE used < Budget /\ used' = used + 1

Now(l) == <<l, gen[l]>>
Pending == {l \in Locs : row[l].st = "pending"}
HasRoom == Cardinality(Pending) < MaxPending

\* -------------------------------------------------------------- receiving

\* `intro.is_timely`. `time.is_past` is strict, so the deadline itself is
\* still in time, and the floor itself is not.
Timely(d) ==
    /\ clock <= d
    /\ d > floor \/ Mutant = "NoFloor"
    /\ d <= clock + Ahead

\* A copy reaches the intro mailbox. It may be new (`store_request` in
\* `mailbox/service`), or, with `Replays`, one that a mailbox that lies
\* serves again after its Ack.
Serve(c) ==
    /\ c \notin held
    /\ Replays \/ c \notin acked
    /\ held' = held \cup {c}
    /\ UNCHANGED <<clock, durable, batch, settled, acked, working, used>>

\* `intro_fetcher.run_round` up to `fetch_batch`, whose answer is any set of
\* copies. The first look at the room only avoids a poll. The second, in
\* `take_batch`, can only end the round, which `LoseRound` covers.
Fetch ==
    /\ name = "live"
    /\ batch = {} /\ settled = {}
    /\ \E some \in SUBSET held \ {{}} :
        /\ batch' = some
        \* Mutant: the batch is acknowledged before it is committed.
        /\ settled' = IF Mutant = "AckFirst" THEN some ELSE {}
    /\ UNCHANGED <<clock, durable, held, acked, working, used>>

\* The commit of `engine.store_intro`, through
\* `store.insert_intro_request`. An unstaffed name approves in the same
\* insert, or leaves the request pending when its allowance is spent or the
\* generated contact name is taken. Both of those can happen at any time,
\* so the model lets either answer be given.
Insert(l, d, st) ==
    LET g == gen[l] + 1 IN
    /\ g \in Gens
    /\ gen' = [gen EXCEPT ![l] = g]
    /\ row' = [row EXCEPT ![l] = [st |-> st, dl |-> d, keep |-> d]]
    /\ made' = [made EXCEPT ![l] = 0]
    /\ consent' = IF Auto /\ st = "approved"
                  THEN consent \cup {<<l, g>>} ELSE consent
    /\ ever' = IF st = "approved" THEN ever \cup {<<l, g>>} ELSE ever

InsertStates ==
    IF Auto \/ Mutant = "AutoStaffed" THEN {"pending", "approved"}
    ELSE {"pending"}

\* Whether the engine answers `NameGone` (`engine.receiving`).
NameGone == name # "live" /\ Mutant # "StoreRemoved"

\* The job `engine.receive_intro` for a copy of an open name: `file_intro`,
\* `keep_longer` and `store_intro`.
Receive(c) ==
    LET l == c[1]
        d == c[2]
        known == row[l].st # "none" /\ Mutant # "ForgetRepeat"
    IN
    CASE c \in Junk ->
            UNCHANGED durable
      [] c \notin Junk /\ known /\ Timely(d) ->
            /\ accepted' = accepted \cup {c}
            /\ repeats' = TRUE
            /\ row' = [row EXCEPT ![l].keep =
                          IF d > @ /\ Mutant # "NoKeepLonger" THEN d ELSE @]
            /\ UNCHANGED <<floor, gen, name, open, refused, passed, made,
                           consent, ever>>
      [] c \notin Junk /\ ~Timely(d) ->
            /\ refused' = refused \cup {c}
            /\ passed' = IF known THEN passed \cup {c} ELSE passed
            /\ UNCHANGED <<floor, row, gen, name, open, accepted, made,
                           consent, ever, repeats>>
      [] OTHER ->
            /\ HasRoom \/ Mutant = "NoRoomCheck"
            /\ accepted' = accepted \cup {c}
            /\ \E st \in InsertStates : Insert(l, d, st)
            /\ UNCHANGED <<floor, name, open, refused, passed, repeats>>

\* `intro_fetcher.take_each` on one copy whose answer arrives. A copy that
\* does not open is settled with nothing stored.
Take(c) ==
    /\ c \in batch
    /\ c \in Junk \/ ~NameGone
    /\ Receive(c)
    /\ batch' = batch \ {c}
    /\ settled' = settled \cup {c}
    /\ UNCHANGED <<clock, held, acked, working, used>>

\* The job commits, but the fetcher never hears so. The round stops there
\* and acknowledges only the copies settled before this one
\* (`Unanswered`).
TakeUnanswered(c) ==
    /\ c \in batch \ Junk
    /\ ~NameGone
    /\ Receive(c)
    /\ batch' = {}
    /\ Spend
    /\ UNCHANGED <<clock, held, settled, acked, working>>

\* The engine answers `NoRoom`, or does not answer and commits nothing. The
\* round stops and acknowledges what it settled before.
StopRound ==
    /\ batch # {}
    /\ batch' = {}
    /\ UNCHANGED <<clock, durable, held, settled, acked, working, used>>

\* The name stopped receiving, so the round ends with no Ack at all
\* (`Removed` in `take_batch`). Mutant: it acknowledges the whole batch.
StopRemoved ==
    /\ batch # {}
    /\ NameGone
    /\ batch' = {}
    /\ settled' = IF Mutant = "AckRemoved" THEN settled \cup batch ELSE {}
    /\ UNCHANGED <<clock, durable, held, acked, working, used>>

\* `intro_fetcher.acknowledge` sends the Ack. The mailbox deletes the
\* copies, or the request is lost and it keeps them.
SendAck ==
    /\ settled # {}
    /\ batch = {} \/ Mutant = "AckFirst"
    /\ acked' = acked \cup settled
    /\ held' \in {held, held \ settled}
    /\ settled' = {}
    /\ UNCHANGED <<clock, durable, batch, working, used>>

\* The round crashed, or `weft` ended it at its deadline
\* (`intro_fetcher.finish_round`), or its Ack was never sent.
LoseRound ==
    /\ batch \cup settled # {}
    /\ batch' = {}
    /\ settled' = {}
    /\ Spend
    /\ UNCHANGED <<clock, durable, held, acked, working>>

\* ---------------------------------------------- the operator and the sweep

\* `engine.approve_intro`: `intro_request.transition` checks the deadline
\* against the clock in the job that commits (`ApproveIntroRequest`).
Approve(l) ==
    /\ row[l].st = "pending"
    /\ clock <= row[l].dl \/ Mutant = "LateApprove"
    /\ row' = [row EXCEPT ![l].st = "approved"]
    /\ consent' = consent \cup {Now(l)}
    /\ ever' = ever \cup {Now(l)}
    /\ UNCHANGED <<clock, floor, gen, name, open, seen, made,
                   repeats, fetching, working, used>>

\* `engine.decline_intro`, which the state machine refuses for anything but
\* a pending request.
Decline(l) ==
    /\ row[l].st \in {"pending"}
         \cup (IF Mutant = "DeclineApproved" THEN {"approved"} ELSE {})
    /\ row' = [row EXCEPT ![l].st = "declined"]
    /\ UNCHANGED <<clock, floor, gen, name, open, seen, made,
                   consent, ever, repeats, fetching, working, used>>

\* `engine.remove_name`. `store.update_intro_names` declines the name's
\* pending requests in the transaction that removes it, and leaves the
\* approved ones. Mutants: it declines nothing, or the approved ones too.
Remove ==
    /\ name = "live"
    /\ name' = "removing"
    /\ LET hit == CASE Mutant = "RemoveOnly" -> {}
                    [] Mutant = "RemoveApproved" -> {"pending", "approved"}
                    [] OTHER -> {"pending"}
       IN row' = [l \in Locs |->
                    IF row[l].st \in hit
                    THEN [row[l] EXCEPT !.st = "declined"] ELSE row[l]]
    /\ UNCHANGED <<clock, floor, gen, open, seen, made, consent,
                   ever, repeats, fetching, working, used>>

\* `store.sweep_intro_requests`: expire the pending requests past their
\* deadline, then delete the finished ones past what they keep, and raise
\* the floor over those, all in one transaction. One sweep can both expire
\* a request and delete it.
Sweep ==
    LET stale == {l \in Locs :
                    /\ row[l].st = "pending"
                         \/ (row[l].st = "approved" /\ Mutant = "TickApproved")
                    /\ row[l].dl < clock}
        ended == {l \in Locs :
                    /\ row[l].st \in Final \/ l \in stale
                    /\ row[l].keep < clock}
        keeps == {row[l].keep : l \in ended}
    IN
    /\ stale \cup ended # {}
    /\ row' = [l \in Locs |->
                 IF l \in ended THEN NoRow
                 ELSE IF l \in stale THEN [row[l] EXCEPT !.st = "expired"]
                 ELSE row[l]]
    \* Mutants: the deletion commits without the floor, or sets it rather
    \* than raising it, so a later sweep can lower it.
    /\ floor' = IF ended = {} \/ Mutant = "DeleteOnly" THEN floor
                ELSE IF Mutant = "SetFloor" THEN Max(keeps)
                ELSE Max({floor} \cup keeps)
    /\ UNCHANGED <<clock, gen, name, open, seen, made, consent,
                   ever, repeats, fetching, working, used>>

\* The operator accepts the same invitation by hand (`engine.accept`), a
\* gap that ADR-017 accepts. It needs no open contact from that invitation.
HandAccept(l) ==
    /\ Hand
    /\ open[l] = 0
    /\ clock <= Expires(l)
    /\ open' = [open EXCEPT ![l] = 1]
    /\ UNCHANGED <<clock, floor, row, gen, name, seen, made,
                   consent, ever, repeats, fetching, working, used>>

\* The operator or the peer closes the contact. A closed contact no longer
\* counts as the invitation's (`RelationshipByInvitation`).
CloseContact(l) ==
    /\ open[l] > 0
    /\ open' = [open EXCEPT ![l] = @ - 1]
    /\ UNCHANGED <<clock, floor, row, gen, name, seen, made,
                   consent, ever, repeats, fetching, working, used>>

\* --------------------------------------------------------------- redeeming

\* Mutants: a ticket is given before the approval. "RedeemAny" also lets
\* that request be redeemed, so it breaks both guards.
AnyTicket == Mutant \in {"TicketAny", "RedeemAny"}

\* The redeemer runs at most one attempt for each request (`Running` in
\* `redeemer.due`). It does not know of the attempts a dead redeemer left.
\* `redeemer.dispatch` starts one for an approved request, and
\* `redeemer.attempt` first asks for the ticket. `max_attempts` limits only
\* how many run at once, and the wait between attempts may be any time.
Start(a, l) ==
    /\ att[a].pc = "idle"
    /\ row[l].st \in {"approved"}
         \cup (IF AnyTicket THEN {"pending"} ELSE {})
    /\ \A b \in Attempts :
         \/ att[b].pc = "idle" \/ att[b].orphan
         \/ <<att[b].loc, att[b].gen>> # Now(l)
         \/ Mutant = "Parallel"
    /\ Len(jobs) < MaxJobs
    /\ att' = [att EXCEPT ![a] = [pc |-> "ask", loc |-> l, gen |-> gen[l],
                                  orphan |-> FALSE]]
    /\ jobs' = Append(jobs, [kind |-> "ticket", a |-> a, loc |-> l,
                             gen |-> gen[l]])
    /\ UNCHANGED <<clock, durable, fetching, used>>

\* `redeemer.fetch` writes `GetBlob`, after `redemption.invitation_file` has
\* decoded the ticket and the dial has succeeded.
GetBlob(a) ==
    /\ att[a].pc = "have"
    /\ att' = [att EXCEPT ![a].pc = "fetching"]
    /\ UNCHANGED <<clock, durable, fetching, jobs, used>>

\* The attempt sends its result to the engine (`engine.redeem_intro` or
\* `engine.fail_intro`). Before `GetBlob` the dial can fail. The ticket and
\* the carrier policy can also refuse, but both are the same for every
\* attempt, so none of that request's attempts would write `GetBlob`. That
\* ending is the same commit as "final" after `GetBlob`, so it is not
\* repeated here: it would let one attempt refuse what another fetched.
\* After `GetBlob` the requester's mailbox decides, so any result is
\* possible.
Report(a, kind) ==
    /\ \/ att[a].pc = "have" /\ kind = "unreached"
       \/ att[a].pc = "fetching" /\ kind \in Troubles \cup {"good"}
    /\ Len(jobs) < MaxJobs
    /\ jobs' = Append(jobs, [kind |-> kind, a |-> a, loc |-> att[a].loc,
                             gen |-> att[a].gen])
    /\ att' = [att EXCEPT ![a].pc = "report"]
    /\ UNCHANGED <<clock, durable, fetching, used>>

\* `intro.judge` against the sealed deadline and the engine's clock.
Over(kind, l) ==
    CASE kind = "final" -> TRUE
      [] kind = "doubtful" -> clock > row[l].dl \/ Mutant = "JudgeEarly"
      [] OTHER -> /\ clock > row[l].dl + Grace \/ Mutant = "UnreachedEarly"
                  /\ Mutant # "NeverOver"

\* `engine.settle_trouble` on a row found approved.
Settle(kind, l) ==
    /\ row' = IF Over(kind, l) THEN [row EXCEPT ![l].st = "failed"] ELSE row
    /\ UNCHANGED <<open, made>>

\* `engine.redeem_intro` on a row found approved, in the order of
\* `redeem_approved`, `join_in_time` and `join_intro`:
\* - An open contact from the invitation ends the request at once.
\* - Otherwise a passed sealed deadline is "doubtful".
\* - Otherwise `relationship.join` refuses an expired invitation by the
\*   invitation's own time, which is "doubtful".
\* - Otherwise the contact and `redeemed` are one commit
\*   (`store.IntroRedeemed`).
\* A join that fails for another reason is "unreached" or "final", which
\* `Report` already covers.
Redeem(l) ==
    LET join == open[l] = 0 \/ Mutant = "NoContactLookup" IN
    IF ~join THEN
        /\ row' = [row EXCEPT ![l].st = "redeemed"]
        /\ UNCHANGED <<open, made>>
    ELSE IF \/ clock > row[l].dl /\ Mutant # "LateContact"
            \/ clock > Expires(l) /\ Mutant # "LateJoin" THEN
        Settle("doubtful", l)
    ELSE
        /\ open' = [open EXCEPT ![l] = @ + 1]
        /\ made' = [made EXCEPT ![l] = @ + 1]
        \* Mutant: the contact commits first, and the end of the request
        \* would be a second commit that a crash can prevent.
        /\ row' = IF Mutant = "SplitRedeem" THEN row
                  ELSE [row EXCEPT ![l].st = "redeemed"]

\* What a redemption needs of its row. The identifier finds the row only if
\* it is still the same request, and `write_intro_end` then needs it
\* approved. Mutants drop one of these conditions.
Redeemable(j) ==
    /\ row[j.loc].st # "none"
    /\ gen[j.loc] = j.gen
    /\ \/ row[j.loc].st = "approved"
       \/ Mutant \in {"RedeemPending", "RedeemAny"}
            /\ row[j.loc].st = "pending"
       \/ Mutant = "RedeemAgain" /\ row[j.loc].st = "redeemed"

\* The engine runs its next attempt request and answers the attempt, if it
\* still waits. `engine.intro_ticket` gives the ticket of an approved row
\* only (`ApprovedIntroTicket`), and any other answer ends the attempt.
Engine ==
    /\ jobs # <<>>
    /\ LET j == Head(jobs)
           gives == /\ gen[j.loc] = j.gen
                    /\ row[j.loc].st \in {"approved"}
                         \cup (IF AnyTicket THEN {"pending"} ELSE {})
       IN
       /\ jobs' = Tail(jobs)
       /\ IF j.a = 0 THEN UNCHANGED att
          ELSE att' = [att EXCEPT ![j.a] =
                          IF j.kind = "ticket" /\ gives
                          THEN [@ EXCEPT !.pc = "have"] ELSE Idle]
       /\ IF j.kind = "ticket" \/ ~Redeemable(j)
          THEN UNCHANGED <<row, open, made>>
          ELSE IF j.kind = "good" THEN Redeem(j.loc)
          ELSE Settle(j.kind, j.loc)
    /\ UNCHANGED <<clock, floor, gen, name, seen, consent, ever,
                   repeats, fetching, used>>

\* The store fails a request, so nothing commits. The attempt is told
\* `StillApproved`. A commit whose answer is lost is `GiveUp`, then
\* `Engine`.
EngineFails ==
    /\ jobs # <<>>
    /\ jobs' = Tail(jobs)
    /\ LET a == Head(jobs).a IN
       IF a = 0 THEN UNCHANGED att ELSE att' = [att EXCEPT ![a] = Idle]
    /\ Spend
    /\ UNCHANGED <<clock, durable, fetching>>

\* The mailbox without `gone`'s claim on an answer. A request that changes
\* something stays to be run. One that only reads a ticket is dropped,
\* because its answer reaches nobody.
Unclaimed(q, gone) ==
    LET keep(j) == j.kind # "ticket" \/ j.a \notin gone
        rest == SelectSeq(q, keep)
    IN [i \in 1..Len(rest) |->
          IF rest[i].a \in gone THEN [rest[i] EXCEPT !.a = 0] ELSE rest[i]]

\* An attempt ends with no result: an engine request timed out, the run's
\* deadline passed or the attempt crashed (`redeemer.settle`). What it has
\* already sent stays in the engine's mailbox. An orphan that is killed is
\* the same step, and costs nothing, because the kill was already sent.
GiveUp(a) ==
    /\ att[a].pc # "idle"
    /\ att' = [att EXCEPT ![a] = Idle]
    /\ jobs' = Unclaimed(jobs, {a})
    /\ IF att[a].orphan THEN UNCHANGED used ELSE Spend
    /\ UNCHANGED <<clock, durable, fetching>>

\* ------------------------------------------------------- crashes and time

\* The whole daemon stops and starts again.
Crash ==
    /\ att' = [a \in Attempts |-> Idle]
    /\ jobs' = <<>>
    /\ batch' = {}
    /\ settled' = {}
    /\ Spend
    /\ UNCHANGED <<clock, durable, held, acked>>

\* A restarted redeemer starts from the rows. Its predecessor's attempts
\* are killed in a chain: the relay is linked to the redeemer, the scope to
\* the relay, and the scope kills the attempt (`weft.start_relayed`). The
\* supervisor waits for none of these, so with `Orphans` an old attempt may
\* take steps after the new redeemer starts. Without it, all are dead by
\* then, and what they sent is still in the engine's mailbox.
RestartRedeemer ==
    /\ \E a \in Attempts : att[a].pc # "idle" /\ ~att[a].orphan
    /\ IF Orphans
       THEN /\ att' = [a \in Attempts |->
                         IF att[a].pc = "idle" THEN Idle
                         ELSE [att[a] EXCEPT !.orphan = TRUE]]
            /\ UNCHANGED jobs
       ELSE /\ att' = [a \in Attempts |-> Idle]
            /\ jobs' = Unclaimed(jobs, Attempts)
    /\ Spend
    /\ UNCHANGED <<clock, durable, fetching>>

\* A restarted engine loses its mailbox, and `rest_for_one` restarts the
\* fetchers and the redeemer with it (`daemon/node`). An old attempt that
\* waits for the lost engine's answer can do nothing more.
RestartEngine ==
    /\ att' = [a \in Attempts |->
                 IF Orphans /\ att[a].pc \in {"have", "fetching"}
                 THEN [att[a] EXCEPT !.orphan = TRUE] ELSE Idle]
    /\ jobs' = <<>>
    /\ batch' = {}
    /\ settled' = {}
    /\ Spend
    /\ UNCHANGED <<clock, durable, held, acked>>

Tick ==
    /\ clock < MaxTime
    /\ clock' = clock + 1
    /\ UNCHANGED <<durable, fetching, working, used>>

\* The clock jumps ahead by any amount, or is set back, which is a fault.
SetClock(t) ==
    /\ t # clock
    /\ clock' = t
    /\ IF t < clock THEN Spend ELSE UNCHANGED used
    /\ UNCHANGED <<durable, fetching, working>>

Next ==
    \/ \E c \in Copies : Serve(c) \/ Take(c) \/ TakeUnanswered(c)
    \/ Fetch \/ StopRound \/ StopRemoved \/ SendAck \/ LoseRound
    \/ \E l \in Locs : \/ Approve(l) \/ Decline(l)
                       \/ HandAccept(l) \/ CloseContact(l)
    \/ Remove \/ Sweep
    \/ \E a \in Attempts :
         \/ \E l \in Locs : Start(a, l)
         \/ GetBlob(a)
         \/ \E kind \in Troubles \cup {"good"} : Report(a, kind)
         \/ GiveUp(a)
    \/ Engine \/ EngineFails
    \/ Crash \/ RestartRedeemer \/ RestartEngine
    \/ Tick \/ \E t \in Times : SetClock(t)

\* The fairness that `ApprovedEnds` needs: while the daemon runs, each of
\* these keeps happening. The redeemer starts due attempts, an attempt
\* reports some result (its one call and its run have deadlines), the
\* engine answers, and a killed orphan dies. The clock moves forward, and a
\* finite `Budget` limits how often it is set back. Nothing is assumed of
\* the requester, its mailbox, the operator, the fetchers or the sweep.
Fairness ==
    /\ \A l \in Locs : WF_vars(\E a \in Attempts : Start(a, l))
    /\ \A a \in Attempts :
         /\ WF_vars(\E kind \in Troubles \cup {"good"} : Report(a, kind))
         /\ WF_vars(att[a].orphan /\ GiveUp(a))
    /\ WF_vars(Engine)
    /\ Ticking => WF_vars(Tick)

Spec == Init /\ [][Next]_vars
LiveSpec == Spec /\ Fairness

\* -------------------------------------------------------------- properties

TypeOK ==
    /\ clock \in Times
    /\ floor \in Times
    /\ row \in [Locs -> [st : States, dl : Times, keep : Times]]
    /\ gen \in [Locs -> Gens]
    /\ name \in {"live", "removing"}
    /\ open \in [Locs -> 0..2]
    /\ held \subseteq Copies
    /\ batch \subseteq Copies
    /\ settled \subseteq Copies
    /\ \A a \in Attempts :
         att[a].pc \in {"idle", "ask", "have", "fetching", "report"}
    /\ Len(jobs) <= MaxJobs
    /\ accepted \subseteq Copies
    /\ refused \subseteq Copies
    /\ passed \subseteq refused
    /\ acked \subseteq Copies

\* Whether this step started a `GetBlob` for an attempt.
Fetches(a) == att[a].pc = "have" /\ att'[a].pc = "fetching"

\* The strict rule: a `GetBlob` starts only while its request's committed
\* state is approved.
GetBlobWhileApproved ==
    [][\A a \in Attempts : Fetches(a) =>
         /\ Now(att[a].loc) = <<att[a].loc, att[a].gen>>
         /\ row[att[a].loc].st = "approved"]_vars

\* The rule that also holds while attempts overlap: a `GetBlob` starts only
\* for a request whose approval has committed. `OnlyOutcomeEnds` then says
\* that the request was never declined and never expired.
GetBlobAfterApproval ==
    [][\A a \in Attempts :
         Fetches(a) => <<att[a].loc, att[a].gen>> \in ever]_vars

\* A request is approved only by its operator, or by its name's policy.
ApprovedByChoice == ever \subseteq consent

\* An approval commits no later than the sealed deadline.
ApprovedInTime ==
    [][\A l \in Locs :
         (row'[l].st = "approved" /\ <<l, gen'[l]>> \notin ever)
           => clock <= row'[l].dl]_vars

\* Redeeming makes a contact only from an approved row, and the row is
\* redeemed in the same commit. A row is redeemed only in a commit after
\* which its invitation has an open contact.
ContactWithRedeemed ==
    [][\A l \in Locs :
         /\ made'[l] > made[l] =>
              row[l].st = "approved" /\ row'[l].st = "redeemed"
         /\ (row[l].st # "redeemed" /\ row'[l].st = "redeemed") =>
              open'[l] > 0]_vars

\* Redeeming one request makes at most one contact. An invitation has at
\* most one open contact, however it was made.
OneContact == \A l \in Locs : made[l] <= 1
OneOpenContact == \A l \in Locs : open[l] <= 1

\* A redemption commits a contact no later than the invitation's own expiry.
ContactBeforeExpiry ==
    [][\A l \in Locs : made'[l] > made[l] => clock <= Expires(l)]_vars

\* A redemption commits a contact no later than the sealed deadline that the
\* operator saw, whatever the invitation's own expiry is.
ContactBeforeDeadline ==
    [][\A l \in Locs : made'[l] > made[l] => clock <= row[l].dl]_vars

\* An approved request ends only as redeemed or failed. No clock, decline
\* or removal ends it, and it is not deleted before it ends.
OnlyOutcomeEnds ==
    [][\A l \in Locs :
         (row[l].st = "approved" /\ row'[l].st # "approved") =>
           row'[l].st \in {"redeemed", "failed"}]_vars

\* An approved request fails only from an attempt's result. A result that a
\* later attempt could change does not end it too early: "doubtful" needs
\* the deadline to have passed and "unreached" needs `Grace` more. An
\* invitation that has expired by its own time counts as "doubtful".
FailedForCause ==
    [][\A l \in Locs :
         (row[l].st = "approved" /\ row'[l].st = "failed") =>
           /\ jobs # <<>>
           /\ LET k == Head(jobs).kind IN
              \/ k = "final"
              \/ k \in {"good", "doubtful"} /\ clock > row[l].dl
              \/ k = "unreached" /\ clock > row[l].dl + Grace]_vars

\* A finished row never changes state. It can only be deleted.
FinishedStays ==
    [][\A l \in Locs :
         row[l].st \in Final => row'[l].st \in {row[l].st, "none"}]_vars

\* Nothing is acknowledged unless it was stored or recognised, or was
\* dropped on purpose: it does not open, or its deadline was not timely.
AckOnlySettled == acked \subseteq accepted \cup refused \cup Junk

\* No copy is stored again once its locator was stored or kept for it,
\* whatever the clock does.
NoReaccept ==
    [][\A l \in Locs :
         gen'[l] > gen[l] => <<l, row'[l].dl>> \notin accepted]_vars

\* Why that holds: while a row is held it keeps its locator for at least as
\* long as every copy it recognised, and afterwards the floor covers them.
DeletedCovered ==
    \A c \in accepted :
      \/ c[2] <= floor
      \/ row[c[1]].st # "none" /\ c[2] <= row[c[1]].keep

FloorRises == [][floor' >= floor]_vars

\* A copy settled as a repeat of a held row is not stored later, even if it
\* was not timely when it was settled. The code does not ensure this:
\* `engine.file_intro` calls `keep_longer` for a timely repeat only.
NoRepeatReaccept ==
    [][\A l \in Locs :
         gen'[l] > gen[l] =>
           <<l, row'[l].dl>> \notin accepted \cup passed]_vars

PendingBound == Cardinality(Pending) <= MaxPending

\* A removed name has nothing for its operator to decide.
NoPendingRemoved == name = "removing" => Pending = {}

\* An approved request eventually ends, under `Fairness`.
ApprovedEnds ==
    \A l \in Locs : row[l].st = "approved" ~> row[l].st # "approved"

\* ------------------------------------------------------------ reachability

\* Each of these says that something never happens. TLC must disprove it.
NeverRedeemed == \A l \in Locs : row[l].st # "redeemed"
NeverDeclined == \A l \in Locs : row[l].st # "declined"
NeverFailed == \A l \in Locs : row[l].st # "failed"
NeverExpired == \A l \in Locs : row[l].st # "expired"

\* A request was deleted under a raised floor, and the clock then went back
\* to where its deadline had not passed.
NeverDeletedSetBack ==
    \A l \in Locs :
      ~(gen[l] > 0 /\ row[l].st = "none" /\ clock <= floor /\ floor > 0)

\* A copy that was settled again as a repeat. `NeverRepeated` finds one
\* after its Ack, which without `Replays` means that the Ack was lost.
\* `NeverRepeatedUnsent` finds one whose commit came before any Ack, which
\* a crash or a lost round prevented.
NeverRepeated ==
    ~(repeats /\ \E c \in settled \cap acked : row[c[1]].st # "none")
NeverRepeatedUnsent ==
    ~(repeats /\ \E c \in settled \ acked : row[c[1]].st # "none")

\* Two attempts for one request are between their ticket and their report.
NeverOverlap ==
    ~(\E a, b \in Attempts :
        /\ a # b
        /\ att[a].pc \in {"have", "fetching"}
        /\ att[b].pc \in {"have", "fetching"}
        /\ att[a].loc = att[b].loc /\ att[a].gen = att[b].gen)

\* A redemption's commit runs after its caller stopped waiting.
NeverLateCommit ==
    ~(jobs # <<>> /\ Head(jobs).a = 0 /\ Head(jobs).kind = "good"
      /\ Redeemable(Head(jobs)))

\* The name is full, and another timely request waits in the round.
NeverFull ==
    ~(~HasRoom /\ \E c \in batch \ Junk :
        row[c[1]].st = "none" /\ Timely(c[2]))

\* The name was removed while a redemption is under way.
NeverRemovedWhileRedeeming ==
    ~(name = "removing" /\ \E a \in Attempts : att[a].pc = "fetching")

\* A name was removed while a timely new copy was already in a batch.
NeverRemovedWithBatch ==
    ~(name = "removing" /\ \E c \in batch \ Junk :
        row[c[1]].st = "none" /\ Timely(c[2]))

\* A copy that does not open was acknowledged.
NeverJunkAcked == acked \cap Junk = {}

\* A request was redeemed with a contact that was accepted by hand.
NeverHandRedeemed ==
    \A l \in Locs : ~(row[l].st = "redeemed" /\ open[l] = 1 /\ made[l] = 0)

\* A request failed, and the contact accepted by hand from its ticket stays.
NeverFailedWithContact ==
    \A l \in Locs : ~(row[l].st = "failed" /\ open[l] = 1)

\* A held locator was kept for a later copy's deadline.
NeverKeptLonger == \A l \in Locs : row[l].keep = row[l].dl

=============================================================================
