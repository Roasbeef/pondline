----------------------------- MODULE Rendezvous -----------------------------
(***************************************************************************)
(* A model of the rendezvous mailbox's slot table (ADR-016),               *)
(* packages/mailbox/src/mailbox/service.gleam over sql/003_rendezvous.sql, *)
(* with two inviters, an honest joiner holding the first inviter's code,   *)
(* a stranger, the sweep and the clock.                                    *)
(*                                                                         *)
(* The mailbox is honest here. Every request is one SQLite transaction run *)
(* by the storage coordinator, the one writer (mailbox/coordinator), so    *)
(* each request is one atomic step. A slot is a row keyed by the           *)
(* inviter-chosen identifier, holding its nameplate, its expiry, the       *)
(* opener's capabilities and, once claimed, the claimant's; its messages   *)
(* are rows keyed by (identifier, side, index) that go with it through    *)
(* `ON DELETE CASCADE` (the store sets `PRAGMA foreign_keys=ON`).          *)
(*                                                                         *)
(* Capabilities are modelled by who holds them: each open is a generation  *)
(* with its own opener capabilities, held by the inviter that opened it,   *)
(* and each claim binds the claimant's party. A message body is its        *)
(* generation and its sender, which is all the properties read.            *)
(*                                                                         *)
(* Switches (each mutant removes one guard):                               *)
(*   ClaimMode  = "first"     a claim binds only an unclaimed slot          *)
(*                            (`claim_rendezvous`, the `IS NULL` guard)    *)
(*              = "replace"   a later claim rebinds the slot (mutant)      *)
(*   DrawMode   = "free"      a nameplate is drawn among those no stored   *)
(*                            slot holds, after the purge, and the UNIQUE  *)
(*                            index stands behind it                       *)
(*              = "unchecked" any nameplate, no index (mutant)             *)
(*   CapMode    = "cap"       an open past the live-slot cap is refused     *)
(*              = "none"      (mutant)                                     *)
(*   ExpiryMode = "filter"    every read that serves a request filters on  *)
(*                            `expires_at >= now`                          *)
(*              = "none"      reads see an expired slot until the sweep    *)
(*                            or a purge deletes it (mutant)               *)
(*   Cascade    = "cascade"   a slot's messages go with it                 *)
(*              = "orphan"    they stay behind (mutant)                    *)
(*   GoneMode   = "fail"      a wait that finds the slot gone ends          *)
(*              = "retry"     it waits on (liveness mutant)                *)
(***************************************************************************)
EXTENDS Integers, FiniteSets, TLC

CONSTANTS
    Ids,         \* Identifiers an inviter may open under.
    Plates,      \* The nameplate space.
    Cap,         \* `limits.max_live_rendezvous`.
    Lifetime,    \* `limits.rendezvous_seconds`, in ticks.
    Claimed,     \* `limits.rendezvous_claimed_seconds`, in ticks.
    MaxTime,     \* The last tick.
    Stranger,    \* Whether the stranger takes part: "yes" | "no".
    ClaimMode,   \* "first" | "replace"
    DrawMode,    \* "free" | "unchecked"
    CapMode,     \* "cap" | "none"
    ExpiryMode,  \* "filter" | "none"
    Cascade,     \* "cascade" | "orphan"
    GoneMode     \* "fail" | "retry"

ASSUME Stranger \in {"yes", "no"}
ASSUME ClaimMode \in {"first", "replace"}
ASSUME DrawMode \in {"free", "unchecked"}
ASSUME CapMode \in {"cap", "none"}
ASSUME ExpiryMode \in {"filter", "none"}
ASSUME Cascade \in {"cascade", "orphan"}
ASSUME GoneMode \in {"fail", "retry"}

Inviters == {"i1", "i2"}
Claimants == {"j", "s"}
Gens == 1..2          \* One open per inviter.
Sides == {0, 1}       \* 0 is the opener's side, 1 the claimant's.
Idx == {0, 1}         \* m2/m4 for the opener, m1/m3 for the claimant.
Times == 0..MaxTime

NoSlot == [gen |-> 0, plate |-> 0, exp |-> 0, claimant |-> "none"]
NoMsg == [gen |-> 0, from |-> "none"]
Empty == [s \in Sides |-> [i \in Idx |-> NoMsg]]

VARIABLES
    now,
    slots,       \* The `rendezvous` table: one row per identifier, or NoSlot.
    msgs,        \* The `rendezvous_messages` table.
    nextGen,     \* The generation the next open takes.
    inv,         \* Each inviter's driver: its step, identifier and generation.
    joiner,      \* The joiner's driver, and the code it was read.
    firstClaim,  \* Ghost: the first party bound to each generation.
    intruded,    \* Ghost: a request was served to a party of neither side.
    stale,       \* Ghost: a request was served on an expired slot.
    leaked       \* Ghost: a fetch returned a message of another generation.

vars == <<now, slots, msgs, nextGen, inv, joiner, firstClaim, intruded,
          stale, leaked>>

Stored(id) == slots[id].gen # 0
Live(id) == Stored(id) /\ slots[id].exp >= now

\* What a read that serves a request can see (`RendezvousById`,
\* `RendezvousByNameplate`): a live slot, or in the mutant any stored one.
Visible(id) == IF ExpiryMode = "filter" THEN Live(id) ELSE Stored(id)

\* `LiveRendezvous`: the count the cap is checked against.
LiveCount == Cardinality({id \in Ids : Live(id)})

\* Who holds the capabilities of a stored slot: the inviter that opened its
\* generation, and the party bound to it.
IsOpener(p, id) == p \in Inviters /\ inv[p].gen = slots[id].gen
                   /\ inv[p].id = id
IsClaimant(p, id) == p \in Claimants /\ slots[id].claimant = p

\* `find_side`: the visible slot and the presenter's side, or nothing.
Serves(p, id) == Visible(id) /\ (IsOpener(p, id) \/ IsClaimant(p, id))
SideOf(p) == IF p \in Inviters THEN 0 ELSE 1

\* The ghosts every served request updates: who it served and when.
Served(p, id) ==
    /\ intruded' = (intruded \/ (p \in Claimants
                                  /\ p # firstClaim[slots[id].gen]))
    /\ stale' = (stale \/ slots[id].exp < now)

\* Deleting slots: a close, the sweep or the purge an open makes first.
Drop(gone) ==
    /\ slots' = [id \in Ids |-> IF id \in gone THEN NoSlot ELSE slots[id]]
    /\ msgs' = IF Cascade = "cascade"
               THEN [id \in Ids |-> IF id \in gone THEN Empty ELSE msgs[id]]
               ELSE msgs

Expired == {id \in Ids : Stored(id) /\ slots[id].exp < now}

Init ==
    /\ now = 0
    /\ slots = [id \in Ids |-> NoSlot]
    /\ msgs = [id \in Ids |-> Empty]
    /\ nextGen = 1
    /\ inv = [p \in Inviters |-> [pc |-> "open", id |-> "none", gen |-> 0,
                                  plate |-> 0]]
    /\ joiner = [pc |-> "code", plate |-> 0, gen |-> 0, id |-> "none"]
    /\ firstClaim = [g \in Gens |-> "none"]
    /\ intruded = FALSE
    /\ stale = FALSE
    /\ leaked = FALSE

(***************************************************************************)
(* `OpenRendezvous` (`open_rendezvous` and `place_rendezvous`): purge the  *)
(* expired slots, then a live slot under the identifier is a conflict      *)
(* (this inviter never retries), then the cap, then the draw and insert,   *)
(* all in one transaction. A slot must be able to expire inside the bound, *)
(* so an inviter that can no longer open in time gives up.                 *)
(***************************************************************************)
Open(p) ==
    /\ inv[p].pc = "open"
    /\ IF now + Lifetime >= MaxTime
       THEN /\ inv' = [inv EXCEPT ![p].pc = "done"]
            /\ UNCHANGED <<slots, msgs, nextGen>>
       ELSE \E id \in Ids :
            LET kept == [x \in Ids |-> IF x \in Expired THEN NoSlot
                                       ELSE slots[x]]
                live == Cardinality({x \in Ids : kept[x].gen # 0})
                free == {pl \in Plates :
                            \A x \in Ids : kept[x].gen = 0 \/ kept[x].plate # pl}
                draws == IF DrawMode = "free" THEN free ELSE Plates
                taken == kept[id].gen # 0
                room == CapMode = "none" \/ live < Cap
            IN IF taken \/ ~room \/ draws = {}
               THEN /\ inv' = [inv EXCEPT ![p].pc = "done"]
                    /\ Drop(Expired)
                    /\ UNCHANGED nextGen
               ELSE \E pl \in draws :
                    /\ slots' = [kept EXCEPT ![id] =
                                    [gen |-> nextGen, plate |-> pl,
                                     exp |-> now + Lifetime,
                                     claimant |-> "none"]]
                    /\ msgs' = IF Cascade = "cascade"
                               THEN [x \in Ids |-> IF x \in Expired
                                                   THEN Empty ELSE msgs[x]]
                               ELSE msgs
                    /\ nextGen' = nextGen + 1
                    /\ inv' = [inv EXCEPT ![p] = [pc |-> "wait1", id |-> id,
                                                  gen |-> nextGen, plate |-> pl]]
    /\ UNCHANGED <<now, joiner, firstClaim, intruded, stale, leaked>>

(***************************************************************************)
(* `ClaimRendezvous` (`claim_rendezvous`, `bind_claimant`,                  *)
(* `repeat_claim`): the visible slot under the nameplate binds an          *)
(* unclaimed slot and shortens its life; a claimed slot answers its own    *)
(* claimant again and refuses everyone else.                               *)
(***************************************************************************)
ClaimOn(p, id) ==
    LET s == slots[id]
        bind == s.claimant = "none" \/ (ClaimMode = "replace" /\ s.claimant # p)
    IN /\ slots' = IF bind
                   THEN [slots EXCEPT ![id].claimant = p,
                                      ![id].exp = IF now + Claimed < s.exp
                                                  THEN now + Claimed ELSE s.exp]
                   ELSE slots
       /\ firstClaim' = IF firstClaim[s.gen] = "none"
                        THEN [firstClaim EXCEPT ![s.gen] = p] ELSE firstClaim
       /\ stale' = (stale \/ s.exp < now)

CanClaim(p, id) ==
    /\ Visible(id)
    /\ (slots[id].claimant \in {"none", p} \/ ClaimMode = "replace")

(***************************************************************************)
(* `RendezvousSend` (`send_rendezvous`, `file_message`): the same bytes     *)
(* again are the same message, other bytes a conflict.                     *)
(***************************************************************************)
Send(p, id, i) ==
    LET side == SideOf(p)
        body == [gen |-> slots[id].gen, from |-> p]
        filed == msgs[id][side][i]
    IN /\ msgs' = IF filed = NoMsg
                  THEN [msgs EXCEPT ![id][side][i] = body] ELSE msgs
       /\ Served(p, id)

\* `RendezvousFetch` of the other side's message at index i, by a reader of
\* the slot's current generation.
Read(p, id, i) == msgs[id][1 - SideOf(p)][i]

Fetched(p, id, i) ==
    leaked' = (leaked \/ (Read(p, id, i) # NoMsg
                          /\ Read(p, id, i).gen # slots[id].gen))

\* A wait that finds the slot gone: the driver's `Gone`.
Gone(p, id) == ~Serves(p, id) /\ GoneMode = "fail"

(***************************************************************************)
(* The inviter's driver, as `inviter_steps` uses the slot: wait for m1,    *)
(* answer m2, wait for m3, send m4 on a match, linger, close. Any request  *)
(* that finds the slot gone ends the run. Its close may be lost.           *)
(***************************************************************************)
Inviter(p) ==
    LET id == inv[p].id IN
    \/ Open(p)
    \/ /\ inv[p].pc \in {"wait1", "wait3"}
       /\ LET i == IF inv[p].pc = "wait1" THEN 0 ELSE 1 IN
          \/ /\ Serves(p, id)
             /\ Read(p, id, i) # NoMsg
             /\ Fetched(p, id, i)
             /\ Served(p, id)
             /\ inv' = [inv EXCEPT ![p].pc =
                          IF i = 0 THEN "send2"
                          ELSE IF Read(p, id, i).from = "j"
                                  /\ joiner.gen = inv[p].gen
                               THEN "send4" ELSE "close"]
             /\ UNCHANGED <<slots, msgs, nextGen, joiner, firstClaim>>
          \/ /\ Gone(p, id)
             /\ inv' = [inv EXCEPT ![p].pc = "done"]
             /\ UNCHANGED <<slots, msgs, nextGen, joiner, firstClaim,
                            intruded, stale, leaked>>
    \/ /\ inv[p].pc \in {"send2", "send4"}
       /\ \/ /\ Serves(p, id)
             /\ Send(p, id, IF inv[p].pc = "send2" THEN 0 ELSE 1)
             /\ inv' = [inv EXCEPT ![p].pc =
                          IF inv[p].pc = "send2" THEN "wait3" ELSE "linger"]
             /\ UNCHANGED <<slots, nextGen, joiner, firstClaim, leaked>>
          \/ /\ Gone(p, id)
             /\ inv' = [inv EXCEPT ![p].pc = "done"]
             /\ UNCHANGED <<slots, msgs, nextGen, joiner, firstClaim,
                            intruded, stale, leaked>>

    \* `linger`: wait for the joiner's close or the slot's end.
    \/ /\ inv[p].pc = "linger"
       /\ Gone(p, id)
       /\ inv' = [inv EXCEPT ![p].pc = "close"]
       /\ UNCHANGED <<slots, msgs, nextGen, joiner, firstClaim, intruded,
                      stale, leaked>>

    \* `close`, best effort: served, lost, or already gone.
    \/ /\ inv[p].pc = "close"
       /\ inv' = [inv EXCEPT ![p].pc = "done"]
       /\ \/ /\ Serves(p, id)
             /\ Drop({id})
             /\ Served(p, id)
          \/ /\ UNCHANGED <<slots, msgs, intruded, stale>>
       /\ UNCHANGED <<nextGen, joiner, firstClaim, leaked>>

(***************************************************************************)
(* The joiner's driver, as `joiner_steps` uses the slot. It is read the    *)
(* first inviter's code once that inviter has opened, claims by its        *)
(* nameplate, and binds to whatever visible slot holds it then: if the     *)
(* inviter's slot is gone and the nameplate drawn again, that is another   *)
(* inviter's slot, as it would be in the code.                             *)
(***************************************************************************)
Joiner ==
    LET id == joiner.id IN
    \/ /\ joiner.pc = "code"
       /\ inv["i1"].gen # 0
       /\ joiner' = [joiner EXCEPT !.pc = "claim", !.plate = inv["i1"].plate,
                                   !.gen = inv["i1"].gen]
       /\ UNCHANGED <<slots, msgs, firstClaim, intruded, stale, leaked>>
    \/ /\ joiner.pc = "code"
       /\ inv["i1"].gen = 0
       /\ inv["i1"].pc = "done"
       /\ joiner' = [joiner EXCEPT !.pc = "done"]
       /\ UNCHANGED <<slots, msgs, firstClaim, intruded, stale, leaked>>
    \/ /\ joiner.pc = "claim"
       /\ \/ \E x \in Ids :
                /\ slots[x].plate = joiner.plate
                /\ CanClaim("j", x)
                /\ ClaimOn("j", x)
                /\ joiner' = [joiner EXCEPT !.pc = "send1", !.id = x]
                /\ UNCHANGED <<msgs, intruded, leaked>>
          \/ /\ \A x \in Ids : ~(slots[x].plate = joiner.plate
                                 /\ CanClaim("j", x))
             /\ joiner' = [joiner EXCEPT !.pc = "done"]
             /\ UNCHANGED <<slots, msgs, firstClaim, intruded, stale, leaked>>
    \/ /\ joiner.pc \in {"send1", "send3"}
       /\ \/ /\ Serves("j", id)
             /\ Send("j", id, IF joiner.pc = "send1" THEN 0 ELSE 1)
             /\ joiner' = [joiner EXCEPT !.pc =
                             IF joiner.pc = "send1" THEN "wait2" ELSE "wait4"]
             /\ UNCHANGED <<slots, firstClaim, leaked>>
          \/ /\ Gone("j", id)
             /\ joiner' = [joiner EXCEPT !.pc = "done"]
             /\ UNCHANGED <<slots, msgs, firstClaim, intruded, stale, leaked>>
    \/ /\ joiner.pc \in {"wait2", "wait4"}
       /\ LET i == IF joiner.pc = "wait2" THEN 0 ELSE 1 IN
          \/ /\ Serves("j", id)
             /\ Read("j", id, i) # NoMsg
             /\ Fetched("j", id, i)
             /\ Served("j", id)
             /\ joiner' = [joiner EXCEPT !.pc =
                             IF i = 0 THEN "send3" ELSE "close"]
             /\ UNCHANGED <<slots, msgs, firstClaim>>
          \/ /\ Gone("j", id)
             /\ joiner' = [joiner EXCEPT !.pc = "done"]
             /\ UNCHANGED <<slots, msgs, firstClaim, intruded, stale, leaked>>

    \* The joiner closes an honest run once m4 is read; the close may be lost.
    \/ /\ joiner.pc = "close"
       /\ joiner' = [joiner EXCEPT !.pc = "done"]
       /\ \/ /\ Serves("j", id)
             /\ Drop({id})
             /\ Served("j", id)
          \/ UNCHANGED <<slots, msgs, intruded, stale>>
       /\ UNCHANGED <<firstClaim, leaked>>

JoinerStep ==
    /\ Joiner
    /\ UNCHANGED <<now, nextGen, inv>>

(***************************************************************************)
(* The stranger: claims any nameplate, and sends, fetches and closes on    *)
(* whatever slot it is bound to. It is never fair.                         *)
(***************************************************************************)
StrangerStep ==
    /\ Stranger = "yes"
    /\ \/ \E x \in Ids :
            /\ CanClaim("s", x)
            /\ slots[x].claimant # "s"
            /\ ClaimOn("s", x)
            /\ UNCHANGED <<msgs, intruded, leaked>>
       \/ \E x \in Ids, i \in Idx :
            /\ Serves("s", x)
            /\ msgs[x][1][i] = NoMsg
            /\ Send("s", x, i)
            /\ UNCHANGED <<slots, firstClaim, leaked>>
       \/ \E x \in Ids, i \in Idx :
            /\ Serves("s", x)
            /\ Fetched("s", x, i)
            /\ Served("s", x)
            /\ UNCHANGED <<slots, msgs, firstClaim>>
       \/ \E x \in Ids :
            /\ Serves("s", x)
            /\ Drop({x})
            /\ Served("s", x)
            /\ UNCHANGED <<firstClaim, leaked>>
    /\ UNCHANGED <<now, nextGen, inv, joiner>>

\* The sweep (`store.sweep`, `purge_expired_rendezvous`).
Sweep ==
    /\ Expired # {}
    /\ Drop(Expired)
    /\ UNCHANGED <<now, nextGen, inv, joiner, firstClaim, intruded, stale,
                   leaked>>

Tick ==
    /\ now < MaxTime
    /\ now' = now + 1
    /\ UNCHANGED <<slots, msgs, nextGen, inv, joiner, firstClaim, intruded,
                   stale, leaked>>

InviterStep(p) ==
    /\ Inviter(p)
    /\ UNCHANGED now

\* The clock has stopped. Every slot has expired by then (an open needs
\* `now + Lifetime < MaxTime`), so a run that has not ended is one whose
\* waits do not end; stuttering here lets TLC report that as a liveness
\* violation of `RunsEnd` rather than as a deadlock.
Idle ==
    /\ now = MaxTime
    /\ UNCHANGED vars

Next ==
    \/ \E p \in Inviters : InviterStep(p)
    \/ JoinerStep
    \/ StrangerStep
    \/ Sweep
    \/ Tick
    \/ Idle

Spec ==
    /\ Init /\ [][Next]_vars
    /\ \A p \in Inviters : WF_vars(InviterStep(p))
    /\ WF_vars(JoinerStep)
    /\ WF_vars(Tick)

(***************************************************************************)
(* Properties.                                                             *)
(***************************************************************************)

TypeOK ==
    /\ now \in Times
    /\ \A id \in Ids :
        /\ slots[id].gen \in 0..2
        /\ slots[id].claimant \in {"none"} \cup Claimants
    /\ nextGen \in 1..3
    /\ intruded \in BOOLEAN /\ stale \in BOOLEAN /\ leaked \in BOOLEAN

\* The first claim stands: a stored slot is bound to the first party that
\* claimed it, and no request is served to a party of neither side.
FirstClaimStands ==
    /\ ~intruded
    /\ \A id \in Ids :
        Stored(id) => slots[id].claimant \in {"none", firstClaim[slots[id].gen]}

\* A nameplate is unique among stored slots, so among live ones.
PlateUnique ==
    \A x, y \in Ids :
        (x # y /\ Stored(x) /\ Stored(y)) => slots[x].plate # slots[y].plate

\* At most `Cap` live slots.
LiveCap == LiveCount <= Cap

\* No request is served on a slot past its expiry.
NoUseAfterExpiry == ~stale

\* No fetch ever returned a message filed in another generation of the slot
\* under that identifier: a message reaches only the slot it was sent to.
MessagesStayInSlot == ~leaked

\* With honest parties on a fair network, every run ends.
RunsEnd == <>(\A p \in Inviters : inv[p].pc = "done") /\ <>(joiner.pc = "done")
=============================================================================
