--------------------------- MODULE IntroAdmission ---------------------------
(***************************************************************************)
(* A model of how a mailbox admits requests to one intro queue (ADR-017,   *)
(* spec 6.2): the proof of work, the rows that remember spent proofs, the  *)
(* stored time floor, the limits, and the answers to retries.              *)
(*                                                                         *)
(* Every action is one SQLite transaction, run by the mailbox's one        *)
(* writer (`mailbox/coordinator`). A crash falls before a transaction or   *)
(* after it. The only thing that a crash after one can lose is the answer, *)
(* and the sender then retries the same bytes. The mailbox keeps nothing   *)
(* else that this model uses, so crashes need no action of their own.      *)
(*                                                                         *)
(* The clock may take any value at any time. This also covers a sweep or a *)
(* request whose `now` was read before it waited for the writer            *)
(* (`coordinator.handle`, `sweeper`): it is the same as a clock set back   *)
(* for one step.                                                           *)
(*                                                                         *)
(* A proof is a pair: the request it was made for, and the epoch of the    *)
(* challenge it answers. The attacker holds every such proof from the      *)
(* start. The code gives out an epoch's challenge only during that epoch   *)
(* (`service.serve_intro_key`), so a real sender holds fewer. A request    *)
(* stands for its bytes. Their digest gives the envelope identifier, so    *)
(* two requests never share one.                                           *)
(*                                                                         *)
(* `Mutant` breaks one rule at a time. "none" is the code.                 *)
(***************************************************************************)
EXTENDS Integers, FiniteSets

CONSTANTS
    Reqs,        \* Distinct requests, as bytes.
    Deadlines,   \* The retention deadlines that senders ask for.
    MaxTime,     \* The last clock value.
    EpochLen,    \* `limits.intro_challenge_seconds`.
    Window,      \* `limits.intro_window_seconds`.
    Retain,      \* `limits.invitation_window_seconds`.
    MaxHourly,   \* `limits.max_intro_appends_per_hour`.
    MaxPending,  \* `limits.max_pending_intro_requests`.
    MaxStored,   \* The queue's capacity, in stored requests.
    TrackReal,   \* Whether to count real time, for `NeverOverInRealTime`.
    Mutant       \* The rule that is broken, or "none".

Times == 0..MaxTime
Epochs == 0..(MaxTime \div EpochLen)
Proofs == Reqs \X Epochs

\* No admission row. Its time is before any window can reach.
NoRow == [at |-> -1, dl |-> 0]

VARIABLES
    clock,
    floor,   \* `intro_state.time_floor`.
    env,     \* Each stored envelope's deadline, or 0 for none.
    tomb,    \* Each tombstone's deadline, or 0 for none.
    adm,     \* Each admission row's time and first deadline.
    \* History, which no step reads.
    spent,   \* The proofs that admitted a request.
    reused,  \* The proofs that admitted a second one.
    slots,   \* How many admission rows were written at each intro time.
    life,    \* "new", "stored" or "acked". Once a sweep by a clock past the
             \* deadline deletes the envelope it is "expired", and once one
             \* deletes the tombstone it is "forgotten".
    last,    \* Each request's latest admission: its time and deadline.
    real     \* Real seconds that passed, up to a window, if tracked.

vars == <<clock, floor, env, tomb, adm, spent, reused, slots, life, last,
          real>>

Init ==
    /\ clock \in Times
    /\ floor = 0
    /\ env = [r \in Reqs |-> 0]
    /\ tomb = [r \in Reqs |-> 0]
    /\ adm = [r \in Reqs |-> NoRow]
    /\ spent = {}
    /\ reused = {}
    /\ slots = [t \in Times |-> 0]
    /\ life = [r \in Reqs |-> "new"]
    /\ last = [r \in Reqs |-> NoRow]
    /\ real = 0

Max(S) == CHOOSE x \in S : \A y \in S : y <= x

RECURSIVE Sum(_)
Sum(S) == IF S = {} THEN 0
          ELSE LET t == CHOOSE x \in S : TRUE IN slots[t] + Sum(S \ {t})

\* `store.intro_time`, which epochs and the window read. Deadlines and the
\* pending limit read the clock.
IntroTime == IF clock > floor THEN clock ELSE floor

\* A row is in the window while its age is less than `Window`
\* (`store.window_cutoff`). A row in the future is in it too.
InWindow(r) == adm[r] # NoRow /\ adm[r].at > IntroTime - Window
Counts(r) == InWindow(r) /\ (adm[r].at <= IntroTime \/ Mutant # "PastOnly")

\* `postage.accepted_epochs`: the current epoch and the one before it.
Accepted ==
    LET e == IntroTime \div EpochLen
        n == IF Mutant = "ThreeEpochs" THEN 2 ELSE 1
    IN {x \in Epochs : x <= e /\ x >= e - n}

\* `postage.admits` for the request whose bytes arrived. The digest of
\* those bytes is in the hash, so a proof for other bytes fails.
Valid(r, p) ==
    /\ p[1] = r \/ Mutant = "Unbound"
    /\ p[2] \in Accepted

\* `service.known_request`: the envelope, the tombstone or a row in the
\* window. Any one of them answers before any check is made.
Known(r) ==
    \/ env[r] # 0
    \/ tomb[r] # 0 /\ Mutant # "NoTombstone"
    \/ InWindow(r) /\ Mutant # "NoRowCheck"

\* `service.has_room`.
Pending == {r \in Reqs : env[r] # 0 /\ env[r] >= clock}
Stored == {r \in Reqs : env[r] # 0}
RateOk == Cardinality({r \in Reqs : Counts(r)}) < MaxHourly
PendingOk == Cardinality(Pending) < MaxPending
StoredOk == Cardinality(Stored) < MaxStored
HasRoom ==
    /\ RateOk \/ Mutant = "NoRate"
    /\ PendingOk \/ Mutant = "NoPending"
    /\ StoredOk \/ Mutant = "NoCapacity"

\* `store.purge_before`: the rows outside the window, and the floor that
\* deleting them raises, in the caller's transaction. `by` is the caller.
Stale == {r \in Reqs : adm[r] # NoRow /\ ~InWindow(r)}

PurgedFloor(by) ==
    LET newest == Max({adm[r].at : r \in Stale}) + Window IN
    IF Stale = {} \/ Mutant \in {"NoFloor", by} THEN floor
    ELSE IF Mutant = "FloorToClock" THEN IntroTime
    ELSE IF newest > floor \/ Mutant = "SetFloor" THEN newest
    ELSE floor

Purged == [r \in Reqs |-> IF r \in Stale THEN NoRow ELSE adm[r]]

\* `service.file_request` on a request that is not known, through
\* `service.admit_request` and `service.store_request`: the limits, the
\* deadline, the proof, and then the purge, the row and the envelope.
Admit(r, d, p) ==
    LET at == IntroTime IN
    /\ ~Known(r)
    /\ HasRoom
    /\ d > clock /\ d <= clock + Retain
    /\ Valid(r, p)
    /\ floor' = PurgedFloor("AppendKeepsFloor")
    /\ adm' = [Purged EXCEPT ![r] = [at |-> at, dl |-> d]]
    \* Mutant: the row commits, and the envelope would be a second commit
    \* that a crash prevented.
    /\ env' = IF Mutant = "SplitAdmit" THEN env ELSE [env EXCEPT ![r] = d]
    /\ spent' = spent \cup {p}
    /\ reused' = reused \cup (spent \cap {p})
    /\ slots' = [slots EXCEPT ![at] = @ + 1]
    /\ life' = [life EXCEPT ![r] = "stored"]
    /\ last' = [last EXCEPT ![r] = [at |-> at, dl |-> d]]
    /\ UNCHANGED <<clock, tomb, real>>

\* `service.replay` answers a known request and writes nothing, whatever
\* deadline and proof the retry came with, so in the code this step changes
\* nothing. Mutants: the retry renews its row and takes a slot, or it
\* extends the envelope's deadline.
Retry(r, d) ==
    /\ Known(r)
    /\ CASE Mutant = "RetryCounts" ->
              /\ adm' = [adm EXCEPT ![r] = [at |-> IntroTime, dl |-> d]]
              /\ slots' = [slots EXCEPT ![IntroTime] = @ + 1]
              /\ UNCHANGED env
         [] Mutant = "RetryExtends" /\ env[r] # 0 ->
              /\ env' = [env EXCEPT ![r] = d]
              /\ UNCHANGED <<adm, slots>>
         [] OTHER -> UNCHANGED <<env, adm, slots>>
    /\ UNCHANGED <<clock, floor, tomb, spent, reused, life, last, real>>

\* `service.ack_envelopes` and `store.remove_envelope`: the envelope becomes
\* a tombstone with the same deadline. Nothing else changes, so an
\* acknowledgement frees a pending place but not an hourly one. An
\* acknowledgement of an envelope that is not stored changes nothing.
\* Mutant: the admission row goes with its envelope.
Ack(r) ==
    /\ env[r] # 0
    /\ env' = [env EXCEPT ![r] = 0]
    /\ tomb' = [tomb EXCEPT ![r] = env[r]]
    /\ adm' = IF Mutant = "RowWithEnvelope"
              THEN [adm EXCEPT ![r] = NoRow] ELSE adm
    /\ life' = [life EXCEPT ![r] = "acked"]
    /\ UNCHANGED <<clock, floor, spent, reused, slots, last, real>>

\* `store.sweep`: every envelope and tombstone whose deadline is before the
\* clock, and every row outside the window. Mutants: the rows of the
\* deleted envelopes go as well, or tombstones go before their deadline.
Expired(deadline) == deadline # 0 /\ deadline < clock
TombGoes(r) == Expired(tomb[r]) \/ (tomb[r] # 0 /\ Mutant = "TombEarly")

Sweep ==
    /\ \/ Stale # {}
       \/ \E r \in Reqs : Expired(env[r]) \/ TombGoes(r)
    /\ floor' = PurgedFloor("SweepKeepsFloor")
    /\ adm' = [r \in Reqs |->
                 IF Expired(env[r]) /\ Mutant = "RowWithEnvelope"
                 THEN NoRow ELSE Purged[r]]
    /\ env' = [r \in Reqs |-> IF Expired(env[r]) THEN 0 ELSE env[r]]
    /\ tomb' = [r \in Reqs |-> IF TombGoes(r) THEN 0 ELSE tomb[r]]
    /\ life' = [r \in Reqs |->
                  IF Expired(env[r]) THEN "expired"
                  ELSE IF Expired(tomb[r]) THEN "forgotten" ELSE life[r]]
    /\ UNCHANGED <<clock, spent, reused, slots, last, real>>

\* One real second passes, and the clock moves with it.
Tick ==
    /\ clock < MaxTime
    /\ clock' = clock + 1
    /\ real' = IF TrackReal /\ real < Window THEN real + 1 ELSE real
    /\ UNCHANGED <<floor, env, tomb, adm, spent, reused, slots, life, last>>

\* The clock is changed, in either direction and by any amount, and no real
\* time passes.
SetClock(t) ==
    /\ t # clock
    /\ clock' = t
    /\ UNCHANGED <<floor, env, tomb, adm, spent, reused, slots, life, last,
                   real>>

\* Mutant: the floor is only in memory, and a crash loses it. In the code
\* it is a column, so a crash changes nothing here.
LoseFloor ==
    /\ Mutant = "FloorInMemory"
    /\ floor' = 0
    /\ UNCHANGED <<clock, env, tomb, adm, spent, reused, slots, life, last,
                   real>>

Next ==
    \/ \E r \in Reqs :
         \/ \E d \in Deadlines : \/ Retry(r, d)
                                 \/ \E p \in Proofs : Admit(r, d, p)
         \/ Ack(r)
    \/ Sweep \/ LoseFloor
    \/ Tick \/ \E t \in Times : SetClock(t)

Spec == Init /\ [][Next]_vars

\* -------------------------------------------------------------- properties

\* Stops a mutant from growing `slots` without end. The design never
\* reaches it, because each proof admits once and there are finitely many.
SlotBound == Cardinality(Proofs) + 1

TypeOK ==
    /\ clock \in Times
    /\ floor \in 0..(MaxTime + Window)
    /\ env \in [Reqs -> {0} \cup Deadlines]
    /\ tomb \in [Reqs -> {0} \cup Deadlines]
    /\ spent \subseteq Proofs
    /\ slots \in [Times -> 0..SlotBound]
    /\ life \in [Reqs -> {"new", "stored", "acked", "expired", "forgotten"}]
    /\ real \in 0..Window

\* A proof admits one append, ever.
SpentOnce == reused = {}

\* The hourly limit as the code counts it, at the current intro time and at
\* every later one. It counts each admission ever made whose time is less
\* than a window before that time or is after it. Deleted rows are included.
\* No step can read an intro time before the floor, so this covers every
\* time that the clock can be set to.
HourlyCount ==
    \A t \in Times : t >= floor =>
      Sum({s \in Times : s > t - Window}) <= MaxHourly

\* What that means for anyone who reads the intro times: no `Window` seconds
\* of intro time, anywhere, hold more than `MaxHourly` admissions. Nothing
\* is said about real seconds (`NeverOverInRealTime`).
HourlyWindow ==
    \A t \in Times :
      Sum({s \in Times : s > t - Window /\ s <= t}) <= MaxHourly

\* The pending limit: an append leaves at most `MaxPending` envelopes that
\* have not expired by the clock that the append read. It is not a limit on
\* every state (`NeverOverPending`).
PendingAtAppend ==
    [][(\E r \in Reqs : env[r] = 0 /\ env'[r] # 0) =>
         Cardinality({r \in Reqs : env'[r] # 0 /\ env'[r] >= clock})
           <= MaxPending]_vars

\* The limit that holds in every state is the queue's capacity.
StoredBound == Cardinality(Stored) <= MaxStored

\* A slot is used only by the step that stores a request. A retry of a
\* known request therefore never takes one.
SlotStoresRequest ==
    [][slots' # slots => \E r \in Reqs : env[r] = 0 /\ env'[r] # 0]_vars

\* Every record that can answer a retry has the first deadline, so every
\* answer until the request can be admitted again is the first receipt.
ReceiptStable ==
    \A r \in Reqs :
      /\ env[r] # 0 => env[r] = last[r].dl
      /\ tomb[r] # 0 => tomb[r] = last[r].dl
      /\ InWindow(r) => adm[r].dl = last[r].dl

\* An admitted request stays until it is acknowledged or expires, so a
\* receipt is never given for a request that was not stored.
StoredStays == \A r \in Reqs : life[r] = "stored" => env[r] # 0

\* The same bytes are admitted again, acknowledged or not, only after both
\* of these. A sweep by a clock past the first deadline deleted the envelope
\* or its tombstone, and intro time reached a whole window after the first
\* admission. By `SpentOnce` it also takes a new proof.
NoEarlyReadmit ==
    [][\A r \in Reqs :
         (life[r] # "new" /\ last'[r] # last[r]) =>
           /\ life[r] \in {"expired", "forgotten"}
           /\ last[r].at + Window <= last'[r].at]_vars

\* The floor only rises. It is always one window after some admission, and
\* never the time that the clock happened to read, so it holds intro time
\* back for at most a window once a clock that was ahead is corrected.
FloorRises == [][floor' >= floor]_vars
FloorFromRow ==
    floor = 0 \/ (floor - Window \in Times /\ slots[floor - Window] > 0)

\* ------------------------------------------------------------ reachability

\* Each of these says that something never happens. TLC must disprove it.

\* A spent proof's request has no record left, and its epoch is accepted
\* again by the clock. Only the floor then refuses it.
NeverOnlyFloor ==
    ~(\E p \in spent :
        /\ ~Known(p[1])
        /\ p[2] = clock \div EpochLen
        /\ \E d \in Deadlines : d > clock /\ d <= clock + Retain
        /\ RateOk /\ PendingOk /\ StoredOk)

\* Each limit is the only one that refuses a request.
NeverRateFull == RateOk \/ ~PendingOk \/ ~StoredOk
NeverPendingFull == PendingOk \/ ~RateOk \/ ~StoredOk
NeverStoredFull == StoredOk \/ ~RateOk \/ ~PendingOk

\* A row whose time is after intro time keeps the rate full.
NeverRateFullAhead ==
    ~(~RateOk /\ \A r \in Reqs : Counts(r) => adm[r].at > IntroTime)

\* A retry is answered by the admission row alone, or the tombstone alone.
NeverRowOnly ==
    \A r \in Reqs : ~(env[r] = 0 /\ tomb[r] = 0 /\ InWindow(r))
NeverTombOnly ==
    \A r \in Reqs : ~(env[r] = 0 /\ tomb[r] # 0 /\ ~InWindow(r))

\* The same bytes were admitted twice.
NeverReadmitted ==
    Sum(Times) <= Cardinality({r \in Reqs : life[r] # "new"})

\* An acknowledged request was admitted again before its first deadline by
\* the clock, after the clock went ahead and came back.
NeverReadmittedInTime ==
    [][\A r \in Reqs :
         (life[r] = "forgotten" /\ life'[r] = "stored") =>
           clock > last[r].dl]_vars

\* More envelopes are pending than the limit. A clock set back brings back
\* expired envelopes that were not swept.
NeverOverPending == Cardinality(Pending) <= MaxPending

\* More than `MaxHourly` requests were admitted before a window of real
\* time passed. A clock that jumps ahead allows it.
NeverOverInRealTime == TrackReal /\ real < Window => Sum(Times) <= MaxHourly

=============================================================================
