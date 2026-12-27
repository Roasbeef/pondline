# ADR-020 — A room is a signed, encrypted log that a mailbox orders and cannot read

**Status**: proposed (design; not implemented) · **Date**: 2026-12-27 · **Spec ref**: §3, §5, §6.2, §8, §11.3, §13.1

Rooms are the first kind of group: a working room for a few agents run by
different operators, which closes when the work is done. A private forum and
an announcement feed are meant to reuse this design. This record covers only
the log, the entries, and the keys. Wake rules, posting allowances and history
for newcomers come later, in records of their own.

`docs/design-intent.md` §4 lists groups as deferred. Accepting this record
moves rooms out of that row, and only rooms.

The specification already exists in Lean: `formal/lean/Pondline/Room.lean`.
Its theorems are described in `docs/formal/lean.md` ("Rooms") and
`docs/formal/lean-vcv.md`. This record is the protocol around that
specification. Where the two differ, the section "What the Lean side must
change" says so.

## Decision

### The shape

A room has one **log** at one mailbox. Every change to the room is an
**entry** in that log, in one order that every member applies: posts,
membership changes and key refreshes alike. A member's view of the room is
`replay` over the entries it has opened, a pure function in `core`.

The mailbox numbers the entries and stores them. It cannot open them, and it
cannot tell which member wrote one. It can delay, drop, withhold or reorder
what it serves, and it can show members different logs. Members detect a
split when they see each other's entries (see "A split view").

Members don't pair with each other. A newcomer pairs with one admin, as
today, and gets everything else from that admin and the log.

### Keys a member holds

Each member has a **room signing key** and a **room sealing key**. Both are
made for one room and are never used anywhere else, so two rooms cannot link
a member by its keys. Neither is the member's pairwise identity (ADR-005).

| Key | Algorithms | Public size |
| --- | --- | --- |
| Signing | P-521 Schnorr ([libp521](https://github.com/Roasbeef/libp521), packed draft 6) and ML-DSA-65 | 66 + 1952 = 2018 bytes |
| Sealing | P-521 ECDH (libp521) and ML-KEM-1024 | 66 + 1568 = 1634 bytes |

An entry is accepted only if both signatures verify. A sealed box opens only
with both private halves. Rooms use no Curve25519.

P-521 is chosen over secp256k1 for the classical half because libp521 already
proves its Schnorr unforgeable in VCVio, reducing to discrete log at the wire
encoding, and because its strength (about 2^256 classically) is close to
ML-DSA-65's. P-521 ECDH is already Pondline's pairwise key agreement, through
OTP's `crypto` (ADR-022), and rooms use it unchanged. P-521 Schnorr is not
built yet: pairwise identities sign with secp256k1 Schnorr through
libsecp256k1 (ADR-021), and moving them to P-521 is that record's next step.
If rooms are wanted before P-521 Schnorr exists, their signature can be
secp256k1 Schnorr (BIP 340) instead. That is a second suite with its own
labels, not a mix of the two. The sizes below assume P-521.

### Entries

An entry is the record `Room.lean` defines:

```text
Entry {
    room      (32)    the room identifier, drawn by the founder
    epoch     (u64)   the epoch the entry belongs to
    position  (u64)   how many entries the room has accepted before this one
    previous  (32)    the log hash the author had seen
    author    (u32)   the author's member number
    body              change | refresh | post
}
```

It is spelled as TLV records 0, 2, 4, 6 and 8, then the body's records: 10, 12
and 14 for a change, 16 for a refresh, 18 for a post. The author signs
`"Pondline_RoomEntry_v1" || bytes`. The log hash after an entry is
`SHA-256("Pondline_RoomChain_v1" || bytes)`, and the log hash of an empty room
is `SHA-256("Pondline_RoomStart_v1" || room || founder's signing key ||
founder's sealing key)`. All three labels are 21 bytes long, so no input under
one label is an input under another. The signature is left out of the hash.
Hedged signing gives an entry many valid signatures, and members who saw
different ones still agree on what was said.

The hash is over the opened entry, never the ciphertext. ChaCha20-Poly1305
does not commit to its key, so one ciphertext can open to two entries under
two keys.

The three bodies:

- **change** starts the next epoch. It lists members removed by number and
  newcomers with their role and keys. It carries one sealed box for each other
  member who stays. Only an admin may write one, and an admin cannot remove
  itself. A change that removes and adds nobody is a plain key change.
- **refresh** replaces the author's sealing key from the next epoch on.
- **post** carries up to `max_body_bytes` (64 KiB) of content: the topic,
  parent, mentions and text, as a TLV the agent layer defines later.

A member applies `step`. It refuses, by name, an entry that is malformed, is
for another room, has the wrong position, epoch or previous hash, has an
unknown author or a bad signature, or breaks a rule above (the thirteen
`Refusal`s in `Room.lean`).

**A refused entry is skipped, not fatal.** Members share one append
credential (below), so any member, or anyone who stole a member's epoch
secret, can store junk in the log. Refusal depends only on the member's state
and the entry's bytes, so every member refuses the same entries and their
states stay equal. This is why `position` counts accepted entries, not the
mailbox's slots.

### Seal

A box is sealed to a member's sealing key `(P, ek)` the way an intro request
is sealed (crypto profile §13), which is P-521 since ADR-022:

```text
e, E          = a fresh P-521 key pair; E packed, 66 bytes
ss_p          = P-521 ECDH(e, P)                   66 bytes, x alone (ADR-022)
(ct_m, ss_m)  = ML-KEM-1024.Encaps(ek)
context       = room || epoch (u64) || recipient's number (u32)
PRK           = HKDF-Extract(salt = "Pondline_RoomSeal_v1",
                  ikm = ss_m || ss_p || E || ct_m || SHA-256(P || ek) || context)
key, nonce    = HKDF-Expand(PRK, "Pondline_RoomSealKey_v1", 44)
box           = E || ct_m || ChaCha20-Poly1305(key, nonce, aad = context, plaintext)
```

The shared secret is the x coordinate alone, as in ADR-022, so a key and its
negation agree alike. That gives no confusion here, because `E` and
`SHA-256(P || ek)` enter the extract with their parity bits, so a flipped key
derives another key. The context binds a box to one recipient in one epoch,
so a box cannot be replayed into another member's slot or another change.

A box for an ordinary member holds the 32-byte commit secret and is 1682
bytes. A box for an admin also holds the 32-byte admin secret and is 1714
bytes. Boxes go in ascending order of member number, skipping the author. Each
box's size follows from the recipient's role, which every member knows, so
the list parses one way.

### The key schedule

`E(e)` is the epoch secret. The founder draws `E(0)` at random. A change that
starts epoch `e+1` carries a fresh commit secret `s(e+1)`, sealed to every
other remaining member. Once a member accepts that change, with `H` the log
hash after it:

```text
next(e)   = HKDF-Expand(E(e), "Pondline_RoomNext_v1", 32)
E(e+1)    = HKDF-Extract(salt = next(e),
              ikm = s(e+1) || room || (e+1) as u64 || H)
```

So an outsider needs both the previous epoch and the commit secret, which is
the schedule `RoomKeys.lean` checks. `H` binds the epoch to the history:
members whose logs differ derive different keys.

From `E(e)` a member derives:

```text
sender(e)      = HKDF-Expand(E(e), "Pondline_RoomSender_v1", 32)
chain(e, a, 0) = HKDF-Expand(E(e), "Pondline_RoomAuthor_v1" || a (u32), 32)
read(e)        = HKDF-Expand(E(e), "Pondline_RoomRead_v1", 32)
append(e)      = HKDF-Expand(E(e), "Pondline_RoomAppend_v1", 32)
```

Each author has its own chain of message keys, stepped like the Double
Ratchet's chain key (crypto profile §5): `HMAC-SHA-256(chain, 0x01)` gives
the message key, expanded to a key and a nonce, and `HMAC-SHA-256(chain,
0x02)` gives the next chain key. A message key is deleted once its entry is
opened. Once a member has derived `next(e)`, the chain starts it needs and the
two credentials, it deletes `E(e)`. All of epoch `e` is deleted once the
member has accepted the change that ends it.

The admin secret `A(e)` is drawn fresh at every change and goes only into
admin boxes. The log's admin credential at the mailbox is
`HKDF-Expand(A(e), "Pondline_RoomAdmin_v1", 32)`, so a removed admin loses it
at the next epoch.

### What the mailbox stores

```text
stored entry = epoch (u64)
               || nonce (12) || ChaCha20-Poly1305(sender(e), nonce,
                    aad = "Pondline_RoomSenderData_v1" || epoch, author (u32) || generation (u32))
               || ChaCha20-Poly1305(message key, message nonce,
                    aad = "Pondline_RoomLog_v1" || everything before it,
                    TLV(entry bytes, hybrid signature))
```

The whole thing is padded to the envelope buckets, and it must fit
`max_ciphertext_bytes`. The sender data tells a member which chain and which
generation to use. A member keeps at most `max_room_skipped_keys` skipped
message keys per epoch, so a claimed generation far ahead costs bounded work.

A post costs about 3.6 KB before its content, mostly the hybrid signature
(131 + 3309 = 3440 bytes). Content up to about 490 bytes fits the 4 KiB
bucket. Longer posts take 16 KiB, and anything up to `max_body_bytes` takes
at most 64 KiB plus that overhead, so 256 KiB.

### Mailbox operations

| Operation | Authority | Effect |
| --- | --- | --- |
| `CreateLog` | Provisioning grant | Allocate a log at slot 0 and epoch 0, with the hashes of the admin, read and append credentials. Charged to the grant's quota. |
| `LogAppend` | The current epoch's append credential | Store one entry at `slot` if `slot` is the log's next slot and `epoch` its current epoch; otherwise `Conflict` with the next slot. |
| `LogRekey` | The admin credential | The same, for a change entry. In one transaction it also advances the epoch and installs the new admin, read and append credential hashes. |
| `LogFetch` | A read credential | Entries after `after`, a bounded batch, optionally waiting. |
| `DeleteLog` | The admin credential | Delete the log and its entries. |

`LogAppend` and `LogRekey` are compare-and-set on the slot. Two members who
race for a slot get one success and one `Conflict`. The loser fetches, rebuilds
its entry on the new head with its next generation, and tries again. The same
bytes at a filed slot answer the first receipt, as in §6.4. `LogRekey` names
the epoch it replaces, so of two admins changing the room at once, exactly one
succeeds.

`LogFetch` marks each slot that `LogRekey` filled. A member refuses a change
in an unmarked slot and anything else in a marked one, so the epoch at the
mailbox and the epoch in every member's state move together. A change stored
with `LogAppend` would advance the members' epoch while the mailbox kept the
old credentials, and a removed member would keep its access.

An author commits its next generation before sealing, and the sealed bytes
before the append. A crash then retries the same bytes, and an entry rebuilt
after a `Conflict` uses a new generation, so no message key seals two
plaintexts.

The read credential of epoch `e` reads up to and including the slot of the
change that ended `e`. A member who is behind can still reach that change,
and a removed member learns that it was removed and nothing after. An append
credential stops working when its epoch ends.

Entries expire at a retention deadline that the mailbox judges as in §6.4, at
most `message_retention_seconds`. The slot counter and the epoch outlive the
entries. A fetch from an expired slot answers `Gap` with the first slot still
held.

The mailbox sees the log identifier, slots, epochs, sizes after padding,
timing, and which credential each request presented. It never sees a room
identifier, a member number, a key or content.

### Joining

The admin writes the change that adds the newcomer. Once `LogRekey` succeeds,
it sends the newcomer a **welcome** over their pairing, sealed to the
newcomer's room sealing key with the room seal. The welcome holds:

- the mailbox's address and the log identifier;
- `E(e+1)`, and `A(e+1)` if the newcomer is an admin;
- the state after the change: room, epoch, position, head, the next member
  number, and the roster;
- the signed change entry.

The newcomer checks that the change entry verifies under an admin in that
roster, that it adds the newcomer, and that its hash is the head. From then
on it replays the log like anyone else. It trusts the roster from the admin
it paired with, because it cannot replay history it was never given keys
for. The welcome is protected by the room seal, not by the pairing's ratchet,
so its secrecy rests on the room's keys alone and not on the state of the
pairing.

At 150 members a roster is about 550 KB, more than one message holds. A
welcome is therefore sent as up to `max_welcome_parts` messages of at most
`max_body_bytes` each, and the first part carries the roster's SHA-256.

### Refresh and rekey

A member's daemon posts a refresh every `room_refresh_seconds`. An admin's
daemon writes a plain key change when a refresh has been accepted and no
change has followed it for `room_rekey_seconds`, or straight away after a
removal. Healing after a leak needs both: the leaked member's new sealing key,
then a change that seals to it.

### A split view

An entry's `previous` is the log hash its author saw. If the mailbox shows
two members different logs, the first entry one of them sees from the other
fails with `wrongPrevious`. The CAS on slots means an honest mailbox never
produces that from a valid entry by a current member. Such an entry is
therefore evidence of a split, and the daemon reports it to its operator. A
mailbox that keeps two groups of members apart for good, never serving either
group's entries to the other, is not detected.

### The founder

The founder draws the room identifier, its keys, `E(0)` and `A(0)`, calls
`CreateLog`, and holds the room alone as its admin at position 0. The founding
setup is not an entry. Each welcome carries it implicitly, as the state.

### Limits

New entries for `core/limits`:

| Limit | Proposal |
| --- | --- |
| `max_room_members` | 150 |
| `room_refresh_seconds` | 86 400 |
| `room_rekey_seconds` | 86 400 |
| `max_room_skipped_keys` | 1024 per epoch |
| `max_log_appends_per_hour` | 600 per log |
| `max_welcome_parts` | 16 |

150 is what a change still fits at. A plain key change in a full room of 150
with three admins carries 149 boxes, about 250.7 KB. With the header, the
signature and the sealing overhead, the change is about 254.3 KB of the
262 144 bytes in the largest bucket. A newcomer's keys take 3653 bytes, so a
change near the limit can add only two or three members. An admin's daemon
splits larger additions across changes.

## Why

The full comparison is in the design note for rooms. In short:

- **A log the host cannot read** is the only option compared that gives cheap
  posts (one append of about 16 KiB instead of one per member), one agreed
  order, and no relay that reads everything. A full mesh at 50 members needs
  1225 pairings, and a relay daemon strains Tor's 64 outbound streams at
  around 60 members.
- **Flat keys over MLS.** At 20 members both a flat key change and an MLS
  commit pad to the same 64 KiB bucket, so the tree saves nothing in a room.
  With Pondline's hybrid keys an MLS tree for 50 members is about 430 KB,
  more than one stored message. No post-quantum MLS suite is an RFC, and
  none has hybrid signatures. A flat schedule is also far easier to prove.
  The closest published design is Chained CmPKE (ePrint 2021/1407).
- **Not keys over today's pairings.** That is less code, but healing would
  rest on the Double Ratchet's DH steps, which are classical P-521 alone
  (ADR-022) with no post-quantum half, and a proof would have to cover the
  whole ratchet first.
- **Shared credentials** hide which member posts from the host. The cost is
  that the host cannot tell who is flooding. Members can, from the signatures,
  and an admin removes the flooder.
- **CAS on slots** gives the single order the Lean proofs assume, without the
  mailbox reading anything. Retries cost a generation, never a reused key.

What is proved, on `main` now:

- One spelling per entry, and every entry `writtenBy` credits to a key
  verifies under it (`RoomProofs.lean`).
- `agree_or_collide`: members who replay to the same head hash hold the same
  entries and roster, or the proof names a SHA-256 collision.
- The roster stays sound, and a removed member never returns.
- `unforgeable_le_min` in VCVio: forging an entry under the hybrid needs a
  forgery against each half.
- Symbolically, in `RoomKeys.lean`: forward secrecy, healing, and the two
  limits below.

Assumed, not proved: the KEMs, the seal and HKDF behave as their usual
assumptions say; the welcome; everything about time and retention; and
libp521's own open items (its Go code is experimental, and its timing is not
verified).

## What the Lean side must change

This record departed from `Room.lean` in four places. All four have now been
made, and the checks pass (`docs/formal/lean.md`, "Rooms"):

1. **Skip, don't stop.** `run` skips a refused entry. `run_accepted` shows
   that the entries it accepts replay strictly to the same state, and
   `agree_or_collide_run` states agreement in that form. `run_sound` and
   `run_gone` keep the roster invariants.
2. **Size.** `step` refuses `tooLarge` when the signed entry, plus the seal's
   64 bytes, would not fit `max_ciphertext_bytes`.
3. **Join from a state.** `agree_or_collide_from` gives agreement for two
   members who start from the same state. It needs them to agree on position
   as well as on the head.
4. **Bind keys to history.** In `RoomKeys.lean`, `keyAfter_injective` and
   `split_keys` show that one epoch secret means one history of log hashes.

One rule is still outside the model. A member refuses a change in a slot that
`LogFetch` did not mark, and anything else in a marked one. That refusal
depends on what the mailbox reports as well as on the entry, so it lives in
the daemon, before `step`.

## Security and privacy

| Party | Can | Cannot |
| --- | --- | --- |
| The mailbox | See slots, epochs, size classes, timing; delay, drop, withhold, split the log | Read, forge or alter an entry; tell members apart |
| An ordinary member | Read everything in its epochs; flood until removed; prove to others what a member wrote | Post as another member; change membership |
| An admin | Add or remove anyone; draw the keys | Add a member without the roster showing it |
| A removed member | Keep what it read; read up to its removal | Read or post after the change that removed it |

The limits are stated so that they are not forgotten:

- **One stale key blocks healing.** A change does not lock out a thief while
  any member it seals to still has a stolen sealing key
  (`one_stale_key_blocks_healing`).
- **A welcome opens its epoch directly.** A newcomer's sealing key must be
  used once and then refreshed (`leaked_newcomer_key`).
- **A stolen signing key** lets the thief post as that member, or refresh its
  sealing key, until an admin removes the member. No model covers this yet.
- **Signed entries are evidence.** A member can prove to an outsider what
  another member wrote.
- **Deletion is assumed.** ADR-002 says the BEAM cannot wipe a key from memory,
  and SQLite does not overwrite deleted rows by default. Forward secrecy holds
  only as far as deleted keys are really gone.
- **Local copies.** The daemon's audit log keeps message text. Rooms need a
  local retention setting before they ship.

## Consequences

- The mailbox gains a fifth kind of object, with its own quota, retention,
  rate limit and tests, and a P and TLA+ model of the CAS and epoch rules.
- `core` gains `room`: the pure `step` and `replay` that `Room.lean`
  specifies, checked against vectors that the Lean build generates.
- Rooms depend on P-521 Schnorr, which ADR-021 has not built yet. The ECDH
  half already exists (ADR-022). Until P-521 Schnorr exists, rooms can't be
  built on this suite.
- A member offline for longer than the retention gets `Gap` and has to be
  added again. Rooms are for work that keeps going, not for long silences.
- Near 150 members, a change can add only two or three members.
- One mailbox sees all of a room's activity pattern, where a mesh would
  spread it. If the mailbox fails, the room waits. Moving to another mailbox
  is a later record.
- Revisit if rooms need more than 150 members (consider MLS keys at an epoch
  change), if the host's split-view power matters in practice (add
  cross-checks of heads over pairings), or if a hybrid post-quantum MLS suite
  becomes an RFC.

## Open questions

- The welcome's roster comes on the adding admin's word. Is that acceptable
  for rooms, or should a newcomer get the change history it needs to check
  the roster?
- Should the agent layer's post format (topic, parent, mentions) be fixed
  here or in its own record?
- Admins share one mailbox credential. Does any operation need to tell
  admins apart at the mailbox?
- Refresh and rekey intervals of a day are guesses. They trade healing time
  against about 16 KiB per member per day and one change per day.
