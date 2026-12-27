import Pondline.TlvProofs

/-
The room specification: what a log entry is, how it is spelled in bytes, and
which logs a member accepts.

A room is an encrypted, append-only log that a mailbox hosts and cannot read.
This file is about the entries after a member has opened them. It is written
before any Gleam, so unlike the other files here it transcribes nothing: it
is the specification a `core` module would be checked against. Every name
and byte layout in it is a draft.

Work moves through it in one direction. `Setup` names the room and its
founder. `step` takes the state a member holds and the next opened entry, and
either refuses it by name or returns the next state. `replay` folds `step`
over a log. The proofs (`RoomProofs.lean`) are about `replay`, so they cover
everything a member does with a log and nothing it does before opening it.

The hash and the signature check are parameters. The theorems hold for every
choice of them; `formal/lean-vcv` supplies the games in which they matter.
-/

namespace Pondline.Room

/-! ## Sizes and limits -/

/-- A SHA-256 digest, and a room identifier. -/
def digestBytes : Nat := 32

/-- A member's room signing key: a packed P-521 point for libp521's Schnorr
(66) then an ML-DSA-65 key (1952). Rooms do not use Ed25519; the pairwise
identity keys of ADR-005 still do, and a room key is a separate key. -/
def signingBytes : Nat := 2018

/-- A room sealing key: a packed P-521 point for libp521's ECDH (66) then an
ML-KEM-1024 key (1568). Like the signing key, it uses no Curve25519. -/
def sealingBytes : Nat := 1634

/-- The most members a room holds. A key change carries one sealed box per
member, and this many still fit the largest ciphertext bucket. -/
def maxMembers : Nat := 150

/-- `limits.max_body_bytes`. -/
def maxContentBytes : Nat := 65536

/-- `limits.max_ciphertext_bytes`, which also bounds the boxes inside. -/
def maxBoxesBytes : Nat := 262144

/-- `limits.max_ciphertext_bytes` again, as the bound on a whole sealed entry:
what the mailbox stores must fit its largest bucket. -/
def maxSealedBytes : Nat := 262144

/-- What the seal adds around a signed entry (ADR-020, "What the mailbox
stores"): the epoch (8), the sender data's nonce, plaintext and tag
(12 + 8 + 16), the entry's own tag (16), and the padding's length (4). -/
def sealOverhead : Nat := 64

/-! ## Entries -/

/-- Whether a member may change the membership. -/
inductive Role where
  | ordinary
  | admin
  deriving DecidableEq, Repr

/-- Someone being added. The room assigns the number, not the admin. -/
structure Newcomer where
  role : Role
  signing : Bytes
  sealing : Bytes
  deriving DecidableEq, Repr

/-- What an entry does. -/
inductive Body where
  /-- Start the next epoch: remove members by number, add newcomers, and carry
  the new group secret, one box per remaining member. An epoch change with
  nobody removed or added is a plain key change. -/
  | change (removed : List Nat) (added : List Newcomer) (boxes : Bytes)
  /-- Replace the author's own sealing key from the next epoch on. -/
  | refresh (sealing : Bytes)
  /-- Say something. -/
  | post (content : Bytes)
  deriving DecidableEq, Repr

/-- One opened log entry. Every field is signed. -/
structure Entry where
  room : Bytes
  epoch : Nat
  position : Nat
  /-- The log hash its author had seen, which commits to all earlier entries. -/
  previous : Bytes
  /-- The author's member number. -/
  author : Nat
  body : Body
  deriving DecidableEq, Repr

/-- An entry and its author's signature. -/
structure Signed where
  entry : Entry
  signature : Bytes
  deriving DecidableEq, Repr

/-- What names a room: its identifier and the founder's keys. -/
structure Setup where
  room : Bytes
  signing : Bytes
  sealing : Bytes
  deriving DecidableEq, Repr

/-! ## Well-formed values

What a total decoder would return. `step` checks it first, so nothing below
has to ask what an oversized or misshapen entry means. -/

/-- A byte string of exactly this length. -/
def Exactly (n : Nat) (b : Bytes) : Prop := b.length = n ∧ Bytes.Valid b

instance (l : Bytes) : Decidable (Bytes.Valid l) :=
  inferInstanceAs (Decidable (∀ b ∈ l, b < 256))

instance (n : Nat) (b : Bytes) : Decidable (Exactly n b) :=
  inferInstanceAs (Decidable (_ ∧ _))

def Newcomer.Ok (n : Newcomer) : Prop :=
  Exactly signingBytes n.signing ∧ Exactly sealingBytes n.sealing

instance (n : Newcomer) : Decidable n.Ok := inferInstanceAs (Decidable (_ ∧ _))

def Body.Ok : Body → Prop
  | .change removed added boxes =>
    removed.length ≤ maxMembers ∧ (∀ n ∈ removed, n < 256 ^ 4) ∧
      added.length ≤ maxMembers ∧ (∀ a ∈ added, a.Ok) ∧
      boxes.length ≤ maxBoxesBytes ∧ Bytes.Valid boxes
  | .refresh sealing => Exactly sealingBytes sealing
  | .post content => content.length ≤ maxContentBytes ∧ Bytes.Valid content

instance : (b : Body) → Decidable b.Ok
  | .change .. => inferInstanceAs (Decidable (_ ∧ _))
  | .refresh _ => inferInstanceAs (Decidable (Exactly _ _))
  | .post _ => inferInstanceAs (Decidable (_ ∧ _))

def Entry.Ok (e : Entry) : Prop :=
  Exactly digestBytes e.room ∧ e.epoch < 256 ^ 8 ∧ e.position < 256 ^ 8 ∧
    Exactly digestBytes e.previous ∧ e.author < 256 ^ 4 ∧ e.body.Ok

instance (e : Entry) : Decidable e.Ok := inferInstanceAs (Decidable (_ ∧ _))

def Setup.Ok (s : Setup) : Prop :=
  Exactly digestBytes s.room ∧ Exactly signingBytes s.signing ∧ Exactly sealingBytes s.sealing

instance (s : Setup) : Decidable s.Ok := inferInstanceAs (Decidable (_ ∧ _))

/-! ## Bytes

An entry is a TLV stream, so it inherits the codec's canonical form. All its
types are even, which makes an old reader refuse a field it does not know.
The body's kind is told by which types are present. -/

def Role.byte : Role → Nat
  | .ordinary => 0
  | .admin => 1

/-- Fixed width: one byte, then both keys. -/
def Newcomer.bytes (n : Newcomer) : Bytes := n.role.byte :: (n.signing ++ n.sealing)

def Body.records : Body → Records
  | .change removed added boxes =>
    [(10, removed.flatMap (writeBE 4)), (12, added.flatMap Newcomer.bytes), (14, boxes)]
  | .refresh sealing => [(16, sealing)]
  | .post content => [(18, content)]

def Entry.records (e : Entry) : Records :=
  (0, e.room) :: (2, writeBE 8 e.epoch) :: (4, writeBE 8 e.position) ::
    (6, e.previous) :: (8, writeBE 4 e.author) :: e.body.records

def Entry.bytes (e : Entry) : Bytes := encodeRecords e.records

/-! Three labels of one length, so no input under one is an input under another. -/

def label (text : String) : Bytes := text.toUTF8.toList.map (·.toNat)

/-- `"Pondline_RoomStart_v1"`, spelled out so that proofs can compute with it. -/
def startLabel : Bytes :=
  [80, 111, 110, 100, 108, 105, 110, 101, 95, 82, 111, 111, 109, 83, 116, 97, 114, 116, 95, 118, 49]

/-- `"Pondline_RoomChain_v1"`. -/
def chainLabel : Bytes :=
  [80, 111, 110, 100, 108, 105, 110, 101, 95, 82, 111, 111, 109, 67, 104, 97, 105, 110, 95, 118, 49]

/-- `"Pondline_RoomEntry_v1"`. -/
def entryLabel : Bytes :=
  [80, 111, 110, 100, 108, 105, 110, 101, 95, 82, 111, 111, 109, 69, 110, 116, 114, 121, 95, 118, 49]

#guard label "Pondline_RoomStart_v1" = startLabel
#guard label "Pondline_RoomChain_v1" = chainLabel
#guard label "Pondline_RoomEntry_v1" = entryLabel

/-- What is hashed to give the log hash of an empty room. -/
def Setup.hashed (s : Setup) : Bytes := startLabel ++ (s.room ++ (s.signing ++ s.sealing))

/-- What is hashed to give the log hash after an entry. The previous hash is
one of the entry's own fields. The signature is left out: hedged signing gives
one entry many valid signatures, and members who saw different ones still
agree on what was said.

The input is the opened entry and not the ciphertext. ChaCha20-Poly1305 does
not commit to its key, so one ciphertext can open to two entries under two
keys, and a hash of ciphertext would call those logs the same. -/
def Entry.hashed (e : Entry) : Bytes := chainLabel ++ e.bytes

/-- What the author signs. -/
def Entry.signed (e : Entry) : Bytes := entryLabel ++ e.bytes

/-- The plaintext the seal encrypts: the entry's bytes, then the signature. -/
def Signed.wire (x : Signed) : Bytes := encodeRecords [(0, x.entry.bytes), (2, x.signature)]

/-- Whether the sealed entry fits one stored message. Only the length matters,
so this is decided on the opened entry, the same way by every member. -/
def Signed.Fits (x : Signed) : Prop := x.wire.length + sealOverhead ≤ maxSealedBytes

instance (x : Signed) : Decidable x.Fits :=
  inferInstanceAs (Decidable (_ ≤ _))

/-! ## State -/

structure Member where
  number : Nat
  role : Role
  signing : Bytes
  sealing : Bytes
  deriving DecidableEq, Repr

/-- Everything a member derives from the log. -/
structure State where
  room : Bytes
  epoch : Nat
  /-- The position the next entry must have. -/
  position : Nat
  head : Bytes
  /-- The number the next newcomer gets. Numbers are never reused, so an old
  entry's author can never come to mean someone else. -/
  next : Nat
  roster : List Member
  deriving DecidableEq, Repr

/-- Why an entry is refused. -/
inductive Refusal where
  | malformed
  | wrongRoom
  | wrongPosition
  | wrongPrevious
  | wrongEpoch
  | unknownAuthor
  | badSignature
  | notAdmin
  | unknownMember
  | removedSelf
  | roomFull
  | outOfNumbers
  | sameKey
  /-- The entry and its signature, once sealed, would not fit one stored
  message. `Entry.Ok` bounds the boxes alone; this bounds everything. -/
  | tooLarge
  deriving DecidableEq, Repr

/-- The hash and the signature check the room runs on. -/
structure Primitives where
  hash : Bytes → Bytes
  /-- Key, message, signature. -/
  verify : Bytes → Bytes → Bytes → Bool

def State.find (s : State) (number : Nat) : Option Member :=
  s.roster.find? (fun m => m.number == number)

/-- Numbers newcomers from `next` on. -/
def enrol : Nat → List Newcomer → List Member
  | _, [] => []
  | next, n :: rest => ⟨next, n.role, n.signing, n.sealing⟩ :: enrol (next + 1) rest

/-- An entry's effect, once its header and signature are accepted. `position`
and `head` are left for `step`, which moves them for every kind of body.

An admin cannot remove itself. It draws the next group secret, so it would
leave knowing the key of the epoch it was removed from. -/
def act (s : State) (author : Member) : Body → Except Refusal State
  | .change removed added _ =>
    if author.role ≠ .admin then .error .notAdmin
    else if ∃ n ∈ removed, s.find n = none then .error .unknownMember
    else if author.number ∈ removed then .error .removedSelf
    else
      let roster := s.roster.filter (fun m => m.number ∉ removed) ++ enrol s.next added
      if roster.length > maxMembers then .error .roomFull
      else if s.next + added.length > 256 ^ 4 then .error .outOfNumbers
      else .ok { s with epoch := s.epoch + 1, next := s.next + added.length, roster }
  | .refresh sealing =>
    if sealing = author.sealing then .error .sameKey
    else .ok { s with
      roster := s.roster.map fun m => if m.number = author.number then { m with sealing } else m }
  | .post _ => .ok s

/-- Accepts or refuses the next entry. -/
def step (p : Primitives) (s : State) (x : Signed) : Except Refusal State :=
  if ¬ x.entry.Ok then .error .malformed
  else if ¬ x.Fits then .error .tooLarge
  else if x.entry.room ≠ s.room then .error .wrongRoom
  else if x.entry.position ≠ s.position then .error .wrongPosition
  else if x.entry.previous ≠ s.head then .error .wrongPrevious
  else if x.entry.epoch ≠ s.epoch then .error .wrongEpoch
  else
    match s.find x.entry.author with
    | none => .error .unknownAuthor
    | some author =>
      if p.verify author.signing x.entry.signed x.signature = false then .error .badSignature
      else
        match act s author x.entry.body with
        | .error why => .error why
        | .ok t => .ok { t with position := s.position + 1, head := p.hash x.entry.hashed }

/-- The state of a room nobody has written to: its founder, alone, as admin. -/
def start (p : Primitives) (s : Setup) : Except Refusal State :=
  if s.Ok then
    .ok ⟨s.room, 0, 0, p.hash s.hashed, 1, [⟨0, .admin, s.signing, s.sealing⟩]⟩
  else .error .malformed

/-- The state after a whole log, given **newest entry first**. -/
def replay (p : Primitives) (setup : Setup) : List Signed → Except Refusal State
  | [] => start p setup
  | x :: older =>
    match replay p setup older with
    | .error why => .error why
    | .ok s => step p s x

/-- The state after entries accepted one by one from a state, **newest
first**. A newcomer starts here from the state its welcome carries
(ADR-020, "Joining"); `replay` is the founder's case. -/
def replayFrom (p : Primitives) (s₀ : State) : List Signed → Except Refusal State
  | [] => .ok s₀
  | x :: older =>
    match replayFrom p s₀ older with
    | .error why => .error why
    | .ok s => step p s x

/-- What a member actually runs over the log it fetched, newest first: an entry
it refuses is skipped and the state stays as it was (ADR-020, "A refused entry
is skipped"). Returns the state and the entries it accepted, newest first.

Refusal is a function of the state and the entry alone, so members who see
the same log skip the same entries. The proofs about a strict log carry over,
because the accepted entries form one (`RoomProofs.run_accepted`). -/
def run (p : Primitives) (s₀ : State) : List Signed → State × List Signed
  | [] => (s₀, [])
  | x :: older =>
    let prior := run p s₀ older
    match step p prior.1 x with
    | .ok t => (t, x :: prior.2)
    | .error _ => prior

/-- The entries of an accepted log whose author held this signing key when it
wrote them, newest first. A log that is refused has none. -/
def writtenBy (p : Primitives) (key : Bytes) (setup : Setup) : List Signed → List Signed
  | [] => []
  | x :: older =>
    match replay p setup older with
    | .error _ => []
    | .ok s =>
      match step p s x, s.find x.entry.author with
      | .ok _, some author =>
        if author.signing = key then x :: writtenBy p key setup older
        else writtenBy p key setup older
      | _, _ => []

/-- The first place where two logs with one log hash force the hash to
collide: two inputs, or `none` if the logs never part. -/
def collide (a b : Setup) : List Entry → List Entry → Option (Bytes × Bytes)
  | [], [] => if a.hashed = b.hashed then none else some (a.hashed, b.hashed)
  | [], y :: _ => some (a.hashed, y.hashed)
  | x :: _, [] => some (x.hashed, b.hashed)
  | x :: older, y :: older' =>
    if x.hashed = y.hashed then collide a b older older' else some (x.hashed, y.hashed)

/-- `collide` for two members who started from one state and accepted the same
number of entries since: the first place, newest first, where the inputs
differ. There is no setup to fall back on, and equal lengths make none
needed. -/
def collideFrom : List Entry → List Entry → Option (Bytes × Bytes)
  | x :: older, y :: older' =>
    if x.hashed = y.hashed then collideFrom older older' else some (x.hashed, y.hashed)
  | _, _ => none

end Pondline.Room
