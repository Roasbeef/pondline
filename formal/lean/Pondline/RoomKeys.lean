/-
The room key schedule, checked symbolically.

Cryptography is perfect in this file: the only ways to learn a key are the
rules of `Learns`. It answers which stolen keys expose which epochs, before
anyone spends effort on probabilities, so it is a check of the design and
not a security proof.

The schedule under test is `E (e+1) = KDF (E e, s (e+1))`. ADR-020 also
mixes in the log hash after the change; the last section shows what that
adds. The entry that starts epoch `e+1` draws `s (e+1)`, seals it to the
sealing key of every other remaining member, and seals `E (e+1)` itself to
any newcomer.

Stolen signing keys are not modelled. A thief who holds one can post as the
member, or replace its sealing key, until an admin removes it.
-/

namespace Pondline.RoomKeys

/-- What the log shows about each epoch change, by the epoch it starts. -/
structure Schedule where
  /-- KEM keys that the commit secret is sealed to. -/
  members : Nat → List Nat
  /-- KEM keys of newcomers, to which the epoch secret itself is sealed. -/
  welcomes : Nat → List Nat

/-- What the attacker stole from devices. -/
structure Leaks where
  /-- The epoch secret, taken from someone who held it. -/
  epoch : Nat → Prop
  /-- The secret half of a KEM key. -/
  kem : Nat → Prop
  /-- The commit secret, taken from the committer. -/
  commit : Nat → Prop

/-- The attacker holds a key that opens one of these boxes. -/
def Opens (l : Leaks) (keys : List Nat) : Prop := ∃ k ∈ keys, l.kem k

mutual
/-- Every way to learn the secret of an epoch. -/
inductive Learns (c : Schedule) (l : Leaks) : Nat → Prop
  | stolen {e} : l.epoch e → Learns c l e
  | welcome {e} : Opens l (c.welcomes e) → Learns c l e
  | derive {e} : Learns c l e → LearnsCommit c l (e + 1) → Learns c l (e + 1)
/-- Every way to learn a commit secret. -/
inductive LearnsCommit (c : Schedule) (l : Leaks) : Nat → Prop
  | stolen {e} : l.commit e → LearnsCommit c l e
  | opened {e} : Opens l (c.members e) → LearnsCommit c l e
end

/-- The attacker can compute the commit secret that starts epoch `e`. -/
def CommitExposed (c : Schedule) (l : Leaks) (e : Nat) : Prop :=
  l.commit e ∨ Opens l (c.members e)

/-- The safety predicate, computed from the leaks alone. -/
def Exposed (c : Schedule) (l : Leaks) : Nat → Prop
  | 0 => l.epoch 0 ∨ Opens l (c.welcomes 0)
  | e + 1 => l.epoch (e + 1) ∨ Opens l (c.welcomes (e + 1)) ∨
      (Exposed c l e ∧ CommitExposed c l (e + 1))

theorem commit_iff (c : Schedule) (l : Leaks) (e : Nat) :
    LearnsCommit c l e ↔ CommitExposed c l e := by
  constructor
  · intro h
    cases h with
    | stolen h => exact .inl h
    | opened h => exact .inr h
  · rintro (h | h)
    · exact .stolen h
    · exact .opened h

/-- The predicate is exact: it names every attack and no non-attack. -/
theorem learns_iff (c : Schedule) (l : Leaks) (e : Nat) :
    Learns c l e ↔ Exposed c l e := by
  induction e with
  | zero =>
    constructor
    · intro h
      cases h with
      | stolen h => exact .inl h
      | welcome h => exact .inr h
    · rintro (h | h)
      · exact .stolen h
      · exact .welcome h
  | succ e ih =>
    constructor
    · intro h
      cases h with
      | stolen h => exact .inl h
      | welcome h => exact .inr (.inl h)
      | derive h s => exact .inr (.inr ⟨ih.mp h, (commit_iff c l _).mp s⟩)
    · rintro (h | h | ⟨h, s⟩)
      · exact .stolen h
      · exact .welcome h
      · exact .derive (ih.mpr h) ((commit_iff c l _).mpr s)

/-- Nothing about epoch `e` itself was stolen, nor a newcomer's key for it. -/
def Untouched (c : Schedule) (l : Leaks) (e : Nat) : Prop :=
  ¬ l.epoch e ∧ ¬ Opens l (c.welcomes e)

/-- **Forward secrecy.** If no epoch up to `e` was touched, epoch `e` stays
secret whatever leaks later, including every KEM key that opened a commit. -/
theorem forward_secrecy (c : Schedule) (l : Leaks) (e : Nat)
    (h : ∀ i ≤ e, Untouched c l i) : ¬ Learns c l e := by
  rw [learns_iff]
  induction e with
  | zero =>
    rintro (x | x)
    · exact (h 0 (Nat.le_refl _)).1 x
    · exact (h 0 (Nat.le_refl _)).2 x
  | succ e ih =>
    rintro (x | x | ⟨x, _⟩)
    · exact (h _ (Nat.le_refl _)).1 x
    · exact (h _ (Nat.le_refl _)).2 x
    · exact ih (fun i hi => h i (Nat.le_succ_of_le hi)) x

/-- **Healing.** One commit whose secret is safe locks the attacker out, even
if it held every earlier epoch. -/
theorem heals (c : Schedule) (l : Leaks) (e : Nat)
    (u : Untouched c l (e + 1)) (s : ¬ CommitExposed c l (e + 1)) :
    ¬ Learns c l (e + 1) := by
  rw [learns_iff]
  rintro (x | x | ⟨_, x⟩)
  · exact u.1 x
  · exact u.2 x
  · exact s x

/-- ... and it stays locked out until something new is stolen. -/
theorem stays_healed (c : Schedule) (l : Leaks) (e n : Nat)
    (start : ¬ Learns c l e) (h : ∀ i, e < i → i ≤ e + n → Untouched c l i) :
    ¬ Learns c l (e + n) := by
  induction n with
  | zero => exact start
  | succ n ih =>
    have prior := ih fun i a b => h i a (by omega)
    rw [learns_iff] at prior ⊢
    have u := h (e + n + 1) (by omega) (by omega)
    rintro (x | x | ⟨x, _⟩)
    · exact u.1 x
    · exact u.2 x
    · exact prior x

/-- **Removal.** A removed member who kept the old epoch secret and all of its
own KEM keys learns nothing, provided the commit was not sealed to them. -/
theorem removed (c : Schedule) (e : Nat) (own : List Nat)
    (m : ∀ k ∈ own, k ∉ c.members (e + 1))
    (w : ∀ k ∈ own, k ∉ c.welcomes (e + 1)) :
    ¬ Learns c ⟨(· ≤ e), (· ∈ own), fun i => i ≤ e⟩ (e + 1) := by
  apply heals
  · refine ⟨fun h => absurd h (Nat.not_succ_le_self e), ?_⟩
    rintro ⟨k, a, b⟩
    exact w k b a
  · rintro (h | ⟨k, a, b⟩)
    · exact absurd h (Nat.not_succ_le_self e)
    · exact m k b a

/-- **A limit of the design.** If the attacker holds epoch `e` and the key of
*any* member the commit is sealed to, the commit does not heal the room. Every
compromised member has to replace its key; healthy members cannot do it. -/
theorem one_stale_key_blocks_healing (c : Schedule) (l : Leaks) (e k : Nat)
    (held : Learns c l e) (stale : l.kem k) (sealed : k ∈ c.members (e + 1)) :
    Learns c l (e + 1) :=
  .derive held (.opened ⟨k, sealed, stale⟩)

/-- **A limit on joining.** A newcomer's key opens the epoch directly, so a
reused or leaked one exposes the epoch with no other leak. -/
theorem leaked_newcomer_key (c : Schedule) (l : Leaks) (e k : Nat)
    (leak : l.kem k) (sealed : k ∈ c.welcomes e) : Learns c l e :=
  .welcome ⟨k, sealed, leak⟩

/-! ## Epoch keys are bound to the log

ADR-020 mixes the log hash after each change into the next epoch secret:
`E(e+1) = KDF(next(e), s(e+1), room, e+1, H)`. Here the KDF is a
constructor, which is what a perfect KDF means in this file: two secrets are
equal only if they were derived from the same inputs. The theorem below says
what that buys. Members whose logs part derive different keys from then on,
so a split view cannot go on reading one room. -/

/-- An epoch secret as a term: the founder's draw, or a derivation from the
previous secret, the commit secret, and the log hash after the change. -/
inductive EpochKey where
  | founded (draw : Nat)
  | derived (previous : EpochKey) (commit : Nat) (head : List Nat)
  deriving DecidableEq

/-- The secret after a run of changes, **newest first**: each carries its
commit secret and the log hash after it. -/
def keyAfter (draw : Nat) : List (Nat × List Nat) → EpochKey
  | [] => .founded draw
  | (commit, head) :: older => .derived (keyAfter draw older) commit head

/-- **One key, one history.** If two members hold the same epoch secret, they
derived it from the same founding draw through the same changes, with the
same commit secrets and the same log hashes, in the same order. -/
theorem keyAfter_injective {d d' : Nat} :
    ∀ {l l' : List (Nat × List Nat)}, keyAfter d l = keyAfter d' l' → d = d' ∧ l = l'
  | [], [], h => by simp only [keyAfter, EpochKey.founded.injEq] at h; exact ⟨h, rfl⟩
  | [], _ :: _, h => by simp [keyAfter] at h
  | _ :: _, [], h => by simp [keyAfter] at h
  | (c, x) :: l, (c', x') :: l', h => by
    simp only [keyAfter, EpochKey.derived.injEq] at h
    obtain ⟨prior, rfl, rfl⟩ := h
    obtain ⟨rfl, rfl⟩ := keyAfter_injective prior
    exact ⟨rfl, rfl⟩

/-- In particular, two log hashes at one change give two keys. -/
theorem split_keys {d : Nat} {older : List (Nat × List Nat)} {c : Nat} {x y : List Nat}
    (h : x ≠ y) : keyAfter d ((c, x) :: older) ≠ keyAfter d ((c, y) :: older) := by
  intro e
  have := (keyAfter_injective e).2
  simp at this
  exact h this

end Pondline.RoomKeys
