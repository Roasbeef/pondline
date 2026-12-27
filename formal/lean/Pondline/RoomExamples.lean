import Pondline.RoomProofs

/-
Rooms that run.

The theorems in `RoomProofs.lean` are about accepted logs, and would be true
and useless if no log were accepted. Here a short room is replayed with toy
primitives, and each refusal is shown to happen. `#guard` evaluates its
argument when this file is built, so a wrong answer fails the build.

The toy hash is the input itself, cut to 32 bytes from a running sum, and the
toy signature is the key's first byte. Neither is secure, and no theorem
mentions them.
-/

namespace Pondline.Room.Example

/-- Not a hash anyone should use: a polynomial in the bytes, modulo 2^256. -/
def toyHash (b : Bytes) : Bytes :=
  writeBE 32 (b.foldl (fun acc x => (acc * 257 + x + 1) % 256 ^ 32) 7)

def toy : Primitives where
  hash := toyHash
  verify key _ signature := signature == key.take 1

def key (n fill : Nat) : Bytes := List.replicate n fill

/-- The founder's signing key is all ones, and its sealing key all twos. -/
def setup : Setup := ⟨key 32 9, key signingBytes 1, key sealingBytes 2⟩

/-- Newcomer `n` signs with a key of all `n`. -/
def newcomer (n : Nat) : Newcomer := ⟨.ordinary, key signingBytes n, key sealingBytes n⟩

def outcome : Except Refusal State → Option State
  | .ok s => some s
  | .error _ => none

/-- Writes the next entry honestly, on top of whatever log is given. -/
def write (author signer : Nat) (body : Body) (log : List Signed) : List Signed :=
  match replay toy setup log with
  | .ok s => ⟨⟨s.room, s.epoch, s.position, s.head, author, body⟩, [signer]⟩ :: log
  | .error _ => log

/-- Why the newest entry of a log is refused, if it is. -/
def refusal (log : List Signed) : Option Refusal :=
  match replay toy setup log with
  | .ok _ => none
  | .error why => some why

/-- The founder adds members 1 and 2, and member 1 posts. -/
def opened : List Signed :=
  write 1 5 (.post [104, 105]) (write 0 1 (.change [] [newcomer 5, newcomer 6] []) [])

/-- Then member 2 replaces its sealing key and is removed. -/
def closed : List Signed :=
  write 0 1 (.change [2] [] []) (write 2 6 (.refresh (key sealingBytes 7)) opened)

def numbers (log : List Signed) : Option (List Nat) :=
  (outcome (replay toy setup log)).map fun s => s.roster.map Member.number

#guard numbers [] = some [0]
#guard numbers opened = some [0, 1, 2]
#guard numbers closed = some [0, 1]
#guard (outcome (replay toy setup closed)).map State.epoch = some 2

-- Attribution finds member 1's one post, and nothing for a stranger's key.
#guard (writtenBy toy (key signingBytes 5) setup closed).map (·.entry.position) = [1]
#guard (writtenBy toy (key signingBytes 8) setup closed).length = 0

-- A newcomer after a removal gets a new number, not the old one.
#guard numbers (write 0 1 (.change [] [newcomer 6] []) closed) = some [0, 1, 3]

/-! Every refusal happens. -/

/-- Changes the newest entry and leaves its signature alone. -/
def tamper (f : Entry → Entry) : List Signed → List Signed
  | [] => []
  | x :: older => { x with entry := f x.entry } :: older

#guard refusal opened = none
#guard refusal (tamper ({ · with previous := [] }) opened) = some .malformed
#guard refusal (tamper ({ · with room := key 32 8 }) opened) = some .wrongRoom
#guard refusal (tamper ({ · with position := 5 }) opened) = some .wrongPosition
#guard refusal (tamper ({ · with previous := key 32 0 }) opened) = some .wrongPrevious
#guard refusal (tamper ({ · with epoch := 0 }) opened) = some .wrongEpoch
#guard refusal (tamper ({ · with author := 9 }) opened) = some .unknownAuthor
#guard refusal (write 1 6 (.post []) opened) = some .badSignature
#guard refusal (write 1 5 (.change [2] [] []) opened) = some .notAdmin
#guard refusal (write 0 1 (.change [7] [] []) opened) = some .unknownMember
#guard refusal (write 0 1 (.change [0] [] []) opened) = some .removedSelf
#guard refusal (write 0 1 (.change [] (List.replicate 148 (newcomer 3)) []) opened) = some .tooLarge
#guard refusal (write 1 5 (.refresh (key sealingBytes 5)) opened) = some .sameKey
#guard refusal (write 2 6 (.post []) closed) = some .unknownAuthor

-- A full room cannot be built in one entry any more, since 148 newcomers do
-- not fit one sealed entry, so `roomFull` is shown on a state directly: a
-- room of 149 that tries to take two more.
#guard (match act ⟨[], 0, 0, [], 149, (List.range 149).map fun n => ⟨n, .admin, [], []⟩⟩
    ⟨0, .admin, [], []⟩ (.change [] [newcomer 3, newcomer 4] []) with
  | .error why => some why | .ok _ => none) = some .roomFull

-- `outOfNumbers` needs 2^32 newcomers, so it is shown on a state directly.
#guard (match act ⟨[], 0, 0, [], 256 ^ 4, [⟨0, .admin, [], []⟩]⟩ ⟨0, .admin, [], []⟩
    (.change [] [newcomer 3] []) with | .error why => some why | .ok _ => none) = some .outOfNumbers

/-! Skipping. A member runs the log it fetched and skips what it refuses;
the state is the one a log without the junk would give. -/

/-- The state the founder starts from. -/
def founded : State := match start toy setup with
  | .ok s => s
  | .error _ => ⟨[], 0, 0, [], 0, []⟩

/-- `opened` with two pieces of junk stored in between: a forged post and a
post that names the wrong head. -/
def noisy : List Signed :=
  match opened with
  | post :: change :: [] =>
    post :: { post with signature := [6] } :: change ::
      [{ change with entry := { change.entry with previous := key 32 0 } }]
  | _ => []

#guard (run toy founded noisy).2.length = 2
#guard some (run toy founded noisy).1 = outcome (replay toy setup opened)
#guard refusal noisy = some .wrongPrevious

/-- Joining from a state. A newcomer given the state after `opened` and then
the rest of `closed` reaches what the founder does. -/
def joined : Option State :=
  match outcome (replay toy setup opened) with
  | some s => outcome (replayFrom toy s (closed.take 2))
  | none => none

#guard joined = outcome (replay toy setup closed)

/-! A split view. With a hash that collides, two logs can share a log hash,
and `collide` finds the inputs that did it. -/

/-- A hash with one value. -/
def constant : Primitives := { toy with hash := fun _ => key 32 0 }

def said (word : Nat) : List Signed := [⟨⟨setup.room, 0, 0, key 32 0, 0, .post [word]⟩, [1]⟩]

#guard ((outcome (replay constant setup (said 1))).map State.head) =
  ((outcome (replay constant setup (said 2))).map State.head)
#guard (outcome (replay constant setup (said 1))).isSome
#guard (match collide setup setup ((said 1).map Signed.entry) ((said 2).map Signed.entry) with
  | some (x, y) => x ≠ y ∧ constant.hash x = constant.hash y
  | none => False)

end Pondline.Room.Example
