import Pondline.Room

/-
Theorems about the room specification.

`agree_or_collide` is the main one: two members who hold the same log hash
hold the same log and the same roster, or `collide` hands back two different
inputs with one hash. It rests on `Entry.bytes_injective`, that no two
well-formed entries share an encoding.

`verified_of_writtenBy` is the other half of the bridge to the forgery game:
everything an accepted log attributes to a key carries a signature that
verifies under that key.

The rest are facts the design leans on: numbers are unique and never reused,
someone can always change the membership, and a removed member stays out.
-/

namespace Pondline.Room

/-! ## One encoding per entry -/

/-- Fixed-width pieces can be told apart after they are joined. -/
theorem flatMap_inj {α : Type} {f : α → Bytes} {P : α → Prop} {n : Nat} (hn : 0 < n)
    (len : ∀ a, P a → (f a).length = n) (inj : ∀ a b, P a → P b → f a = f b → a = b) :
    ∀ l l' : List α, (∀ a ∈ l, P a) → (∀ a ∈ l', P a) → l.flatMap f = l'.flatMap f → l = l'
  | [], [], _, _, _ => rfl
  | [], b :: l', _, h', h => by
    have := congrArg List.length h
    simp only [List.flatMap_nil, List.flatMap_cons, List.length_append, List.length_nil,
      len b (h' b (by simp))] at this
    omega
  | a :: l, [], h, _, e => by
    have := congrArg List.length e
    simp only [List.flatMap_nil, List.flatMap_cons, List.length_append, List.length_nil,
      len a (h a (by simp))] at this
    omega
  | a :: l, b :: l', h, h', e => by
    have ha := h a (by simp)
    have hb := h' b (by simp)
    simp only [List.flatMap_cons] at e
    obtain ⟨e1, e2⟩ := List.append_inj e (by rw [len a ha, len b hb])
    rw [inj a b ha hb e1, flatMap_inj hn len inj l l' (fun x hx => h x (by simp [hx]))
      (fun x hx => h' x (by simp [hx])) e2]

theorem writeBE_inj {n v w : Nat} (hv : v < 256 ^ n) (hw : w < 256 ^ n)
    (h : writeBE n v = writeBE n w) : v = w := by
  have := congrArg valBE h
  rwa [valBE_writeBE, valBE_writeBE, Nat.mod_eq_of_lt hv, Nat.mod_eq_of_lt hw] at this

theorem Role.byte_inj {a b : Role} (h : a.byte = b.byte) : a = b := by
  cases a <;> cases b <;> simp [Role.byte] at h ⊢

theorem Newcomer.bytes_length {a : Newcomer} (h : a.Ok) :
    a.bytes.length = 1 + (signingBytes + sealingBytes) := by
  simp only [Newcomer.bytes, List.length_cons, List.length_append, h.1.1, h.2.1]; omega

theorem Newcomer.bytes_inj {a b : Newcomer} (ha : a.Ok) (hb : b.Ok) (h : a.bytes = b.bytes) :
    a = b := by
  obtain ⟨r, s, k⟩ := a
  obtain ⟨r', s', k'⟩ := b
  simp only [Newcomer.bytes, List.cons.injEq] at h
  obtain ⟨h1, h2⟩ := h
  obtain ⟨h2, h3⟩ := List.append_inj h2 (ha.1.1.trans hb.1.1.symm)
  rw [Role.byte_inj h1, h2, h3]

theorem Newcomer.bytes_valid {a : Newcomer} (h : a.Ok) : Bytes.Valid a.bytes := by
  rw [Newcomer.bytes, Bytes.valid_cons, Bytes.valid_append]
  exact ⟨by cases a.role <;> simp [Role.byte], h.1.2, h.2.2⟩

theorem valid_flatMap {α : Type} {f : α → Bytes} {l : List α}
    (h : ∀ a ∈ l, Bytes.Valid (f a)) : Bytes.Valid (l.flatMap f) := by
  intro b hb
  obtain ⟨a, ha, hb⟩ := List.mem_flatMap.1 hb
  exact h a ha b hb

theorem length_flatMap {α : Type} {f : α → Bytes} {n : Nat} {l : List α}
    (h : ∀ a ∈ l, (f a).length = n) : (l.flatMap f).length = l.length * n := by
  induction l with
  | nil => simp
  | cons a l ih =>
    rw [List.flatMap_cons, List.length_append, h a (by simp), ih fun x hx => h x (by simp [hx]),
      List.length_cons, Nat.succ_mul, Nat.add_comm]

theorem Body.records_ok {b : Body} (h : b.Ok) : RecsOk 8 b.records := by
  cases b with
  | change removed added boxes =>
    obtain ⟨h1, _, h3, h4, h5, h6⟩ := h
    have l1 : (removed.flatMap (writeBE 4)).length = removed.length * 4 :=
      length_flatMap fun _ _ => length_writeBE _ _
    have l2 : (added.flatMap Newcomer.bytes).length =
        added.length * (1 + (signingBytes + sealingBytes)) :=
      length_flatMap fun a ha => Newcomer.bytes_length (h4 a ha)
    simp only [maxMembers, maxBoxesBytes] at h1 h3 h5
    simp only [Body.records, RecsOk, l1, l2, signingBytes, sealingBytes, maxU64]
    refine ⟨by omega, by omega, by omega, valid_flatMap fun _ _ => valid_writeBE _ _, by omega,
      by omega, by omega, valid_flatMap fun a ha => Newcomer.bytes_valid (h4 a ha), by omega,
      by omega, by omega, h6, trivial⟩
  | refresh sealing =>
    simp only [Body.records, RecsOk, h.1, sealingBytes, maxU64]
    exact ⟨by omega, by omega, by omega, h.2, trivial⟩
  | post content =>
    have := h.1
    simp only [maxContentBytes] at this
    simp only [Body.records, RecsOk, maxU64]
    exact ⟨by omega, by omega, by omega, h.2, trivial⟩

theorem Entry.records_ok {e : Entry} (h : e.Ok) : RecsOk (-1) e.records := by
  obtain ⟨h1, _, _, h4, _, h6⟩ := h
  simp only [Entry.records, RecsOk, h1.1, h4.1, length_writeBE, digestBytes, maxU64]
  exact ⟨by omega, by omega, by omega, h1.2, by omega, by omega, by omega, valid_writeBE _ _,
    by omega, by omega, by omega, valid_writeBE _ _, by omega, by omega, by omega, h4.2,
    by omega, by omega, by omega, valid_writeBE _ _, Body.records_ok h6⟩

theorem Body.records_inj {a b : Body} (ha : a.Ok) (hb : b.Ok) (h : a.records = b.records) :
    a = b := by
  cases a <;> cases b <;>
    simp only [Body.records, List.cons.injEq, Prod.mk.injEq, and_true, true_and, reduceCtorEq,
      Nat.reduceEqDiff, false_and, and_false] at h
  · obtain ⟨h1, h2, h3⟩ := h
    rw [flatMap_inj (P := (· < 256 ^ 4)) (n := 4) (by omega) (fun _ _ => length_writeBE _ _)
        (fun _ _ => writeBE_inj) _ _ ha.2.1 hb.2.1 h1,
      flatMap_inj (P := Newcomer.Ok) (by omega) (fun _ => Newcomer.bytes_length)
        (fun _ _ => Newcomer.bytes_inj) _ _ ha.2.2.2.1 hb.2.2.2.1 h2, h3]
  · rw [h]
  · rw [h]

/-- **One encoding per entry.** Two well-formed entries with the same bytes
are the same entry, down to every member number and key inside. -/
theorem Entry.bytes_injective {a b : Entry} (ha : a.Ok) (hb : b.Ok) (h : a.bytes = b.bytes) :
    a = b := by
  have pa := parseRecords_encode _ _ (Entry.records_ok ha)
  have pb := parseRecords_encode _ _ (Entry.records_ok hb)
  have hr : a.records = b.records := by
    rw [show encodeRecords a.records = encodeRecords b.records from h, pb] at pa
    exact (Except.ok.inj pa).symm
  obtain ⟨r, e, n, p, w, body⟩ := a
  obtain ⟨r', e', n', p', w', body'⟩ := b
  simp only [Entry.records, List.cons.injEq, Prod.mk.injEq, true_and] at hr
  obtain ⟨h1, h2, h3, h4, h5, h6⟩ := hr
  have h2 : e = e' := writeBE_inj ha.2.1 hb.2.1 h2
  have h3 : n = n' := writeBE_inj ha.2.2.1 hb.2.2.1 h3
  have h5 : w = w' := writeBE_inj ha.2.2.2.2.1 hb.2.2.2.2.1 h5
  have h6 : body = body' := Body.records_inj ha.2.2.2.2.2 hb.2.2.2.2.2 h6
  rw [h1, h2, h3, h4, h5, h6]

theorem Entry.hashed_injective {a b : Entry} (ha : a.Ok) (hb : b.Ok) (h : a.hashed = b.hashed) :
    a = b := Entry.bytes_injective ha hb (List.append_cancel_left h)

/-- Two well-formed entries never share a signature input. -/
theorem Entry.signed_injective {a b : Entry} (ha : a.Ok) (hb : b.Ok) (h : a.signed = b.signed) :
    a = b := Entry.bytes_injective ha hb (List.append_cancel_left h)

theorem Setup.hashed_injective {a b : Setup} (ha : a.Ok) (hb : b.Ok) (h : a.hashed = b.hashed) :
    a = b := by
  obtain ⟨r, s, k⟩ := a
  obtain ⟨r', s', k'⟩ := b
  obtain ⟨h1, h⟩ := List.append_inj (List.append_cancel_left h) (ha.1.1.trans hb.1.1.symm)
  obtain ⟨h2, h3⟩ := List.append_inj h (ha.2.1.1.trans hb.2.1.1.symm)
  simp only at h1 h2 h3
  rw [h1, h2, h3]

/-- An empty room's hash input is never an entry's. -/
theorem Setup.hashed_ne_entry (s : Setup) (e : Entry) : s.hashed ≠ e.hashed := by
  intro h
  exact absurd (List.append_inj h rfl).1 (by decide)

/-! ## What acceptance means -/

/-- Every check `step` makes, read back from its success. -/
theorem step_ok {p : Primitives} {s t : State} {x : Signed} (h : step p s x = .ok t) :
    x.entry.Ok ∧ x.entry.room = s.room ∧ x.entry.position = s.position ∧
      x.entry.previous = s.head ∧ x.entry.epoch = s.epoch ∧
      ∃ author u, s.find x.entry.author = some author ∧
        p.verify author.signing x.entry.signed x.signature = true ∧
        act s author x.entry.body = .ok u ∧
        t = { u with position := s.position + 1, head := p.hash x.entry.hashed } := by
  unfold step at h
  split at h
  · cases h
  rename_i h1
  split at h
  · cases h
  split at h
  · cases h
  rename_i h2
  split at h
  · cases h
  rename_i h3
  split at h
  · cases h
  rename_i h4
  split at h
  · cases h
  rename_i h5
  split at h
  · cases h
  rename_i author h6
  split at h
  · cases h
  rename_i h7
  split at h
  · cases h
  rename_i u h8
  cases h
  exact ⟨Decidable.not_not.1 h1, Decidable.not_not.1 h2, Decidable.not_not.1 h3,
    Decidable.not_not.1 h4, Decidable.not_not.1 h5, author, u, h6, by simpa using h7, h8, rfl⟩

theorem start_ok {p : Primitives} {a : Setup} {s : State} (h : start p a = .ok s) :
    a.Ok ∧ s = ⟨a.room, 0, 0, p.hash a.hashed, 1, [⟨0, .admin, a.signing, a.sealing⟩]⟩ := by
  unfold start at h
  split at h
  · rename_i ok; cases h; exact ⟨ok, rfl⟩
  · cases h

theorem replay_cons {p : Primitives} {a : Setup} {x : Signed} {older : List Signed} {t : State}
    (h : replay p a (x :: older) = .ok t) :
    ∃ s, replay p a older = .ok s ∧ step p s x = .ok t := by
  rw [replay] at h
  split at h
  · cases h
  · rename_i s hs; exact ⟨s, hs, h⟩

/-- **What is attributed to a key was signed by it.** Every entry an accepted
log attributes to a signing key is well formed, and its signature verifies
under that key over every field of the entry. -/
theorem verified_of_writtenBy {p : Primitives} {key : Bytes} {a : Setup} {x : Signed} :
    ∀ {log : List Signed}, x ∈ writtenBy p key a log →
      x.entry.Ok ∧ p.verify key x.entry.signed x.signature = true
  | [], h => by simp [writtenBy] at h
  | y :: older, h => by
    rw [writtenBy] at h
    split at h
    · simp at h
    · split at h
      · rename_i author hstep hfind
        obtain ⟨ok, _, _, _, _, author', _, hfind', hver, _, _⟩ := step_ok hstep
        rw [hfind] at hfind'
        cases hfind'
        split at h
        · rename_i hkey
          rcases List.mem_cons.1 h with rfl | h
          · exact ⟨ok, hkey ▸ hver⟩
          · exact verified_of_writtenBy h
        · exact verified_of_writtenBy h
      · simp at h

/-- **Nothing is missed.** Wherever an entry sits in an accepted log, if the
member it names held the key at that point, `writtenBy` lists it. -/
theorem mem_writtenBy {p : Primitives} {key : Bytes} {a : Setup} {x : Signed}
    {older : List Signed} {s : State} {author : Member} (hs : replay p a older = .ok s)
    (hf : s.find x.entry.author = some author) (hk : author.signing = key) :
    ∀ (newer : List Signed) {t : State}, replay p a (newer ++ x :: older) = .ok t →
      x ∈ writtenBy p key a (newer ++ x :: older)
  | [], t, h => by
    obtain ⟨s', hs', h⟩ := replay_cons h
    rw [hs] at hs'
    cases hs'
    simp [writtenBy, hs, h, hf, hk]
  | y :: newer, t, h => by
    obtain ⟨s', hs', h⟩ := replay_cons h
    have hs' : replay p a (newer ++ x :: older) = .ok s' := hs'
    obtain ⟨_, _, _, _, _, b, _, hb, _⟩ := step_ok h
    have := mem_writtenBy hs hf hk newer hs'
    by_cases e : b.signing = key
    · simp [writtenBy, hs', h, hb, e, this]
    · simp [writtenBy, hs', h, hb, e, this]

/-! ## Agreement -/

/-- Two valid signatures on one entry lead to one state. -/
theorem step_entry {p : Primitives} {s t t' : State} {x y : Signed} (e : x.entry = y.entry)
    (h : step p s x = .ok t) (h' : step p s y = .ok t') : t = t' := by
  obtain ⟨_, _, _, _, _, a, u, f, _, g, rfl⟩ := step_ok h
  obtain ⟨_, _, _, _, _, a', u', f', _, g', rfl⟩ := step_ok h'
  rw [← e, f] at f'
  cases f'
  rw [← e, g] at g'
  cases g'
  rw [e]

/-- **Agreement.** If two members accepted logs and hold the same log hash,
then the rooms, the entries and the states are all the same, the roster
included; or `collide` returns two different byte strings with one hash.

Nothing is assumed about the logs' lengths, about who wrote them, or about the
hash and the signature check. -/
theorem agree_or_collide (p : Primitives) (a b : Setup) :
    ∀ (l l' : List Signed) (s t : State), replay p a l = .ok s → replay p b l' = .ok t →
      s.head = t.head →
      (a = b ∧ l.map Signed.entry = l'.map Signed.entry ∧ s = t) ∨
        ∃ x y, collide a b (l.map Signed.entry) (l'.map Signed.entry) = some (x, y) ∧
          x ≠ y ∧ p.hash x = p.hash y
  | [], [], s, t, hs, ht, same => by
    obtain ⟨oka, rfl⟩ := start_ok hs
    obtain ⟨okb, rfl⟩ := start_ok ht
    by_cases h : a.hashed = b.hashed
    · obtain rfl := Setup.hashed_injective oka okb h
      exact .inl ⟨rfl, rfl, rfl⟩
    · exact .inr ⟨_, _, by simp [collide, h], h, same⟩
  | [], y :: l', s, t, hs, ht, same => by
    obtain ⟨_, rfl⟩ := start_ok hs
    obtain ⟨_, _, ht⟩ := replay_cons ht
    obtain ⟨_, _, _, _, _, _, _, _, _, _, rfl⟩ := step_ok ht
    exact .inr ⟨_, _, rfl, Setup.hashed_ne_entry _ _, same⟩
  | x :: l, [], s, t, hs, ht, same => by
    obtain ⟨_, rfl⟩ := start_ok ht
    obtain ⟨_, _, hs⟩ := replay_cons hs
    obtain ⟨_, _, _, _, _, _, _, _, _, _, rfl⟩ := step_ok hs
    exact .inr ⟨_, _, rfl, (Setup.hashed_ne_entry _ _).symm, same⟩
  | x :: l, y :: l', s, t, hs, ht, same => by
    obtain ⟨s', rs, hs⟩ := replay_cons hs
    obtain ⟨t', rt, ht⟩ := replay_cons ht
    obtain ⟨okx, _, _, px, _, _, _, _, _, _, es⟩ := step_ok hs
    obtain ⟨oky, _, _, py, _, _, _, _, _, _, et⟩ := step_ok ht
    have heads : p.hash x.entry.hashed = p.hash y.entry.hashed := by
      rw [es, et] at same; exact same
    by_cases h : x.entry.hashed = y.entry.hashed
    · have e := Entry.hashed_injective okx oky h
      have prior : s'.head = t'.head := by rw [← px, ← py, e]
      rcases agree_or_collide p a b l l' s' t' rs rt prior with ⟨r, m, q⟩ | ⟨u, v, c, r⟩
      · subst q
        exact .inl ⟨r, by simp [e, m], step_entry e hs ht⟩
      · exact .inr ⟨u, v, by simpa [collide, h] using c, r⟩
    · exact .inr ⟨_, _, by simp [collide, h], h, heads⟩

/-! ## Joining from a state, and skipping what is refused -/

theorem replayFrom_cons {p : Primitives} {s₀ : State} {x : Signed} {older : List Signed}
    {t : State} (h : replayFrom p s₀ (x :: older) = .ok t) :
    ∃ s, replayFrom p s₀ older = .ok s ∧ step p s x = .ok t := by
  rw [replayFrom] at h
  split at h
  · cases h
  · rename_i s hs; exact ⟨s, hs, h⟩

/-- An accepted entry moves the position by one. -/
theorem step_position {p : Primitives} {s t : State} {x : Signed} (h : step p s x = .ok t) :
    t.position = s.position + 1 := by
  obtain ⟨_, _, _, _, _, _, _, _, _, _, rfl⟩ := step_ok h
  rfl

/-- The position counts the accepted entries. -/
theorem replayFrom_position {p : Primitives} {s₀ : State} :
    ∀ {l : List Signed} {s : State}, replayFrom p s₀ l = .ok s → s.position = s₀.position + l.length
  | [], s, h => by cases h; rfl
  | x :: l, t, h => by
    obtain ⟨s, hs, h⟩ := replayFrom_cons h
    rw [step_position h, replayFrom_position hs]
    simp only [List.length_cons]
    omega

/-- The founder's replay is a replay from the state `start` gives. -/
theorem replay_eq_from {p : Primitives} {a : Setup} {s₀ : State} (h : start p a = .ok s₀) :
    ∀ l : List Signed, replay p a l = replayFrom p s₀ l
  | [] => by simp [replay, replayFrom, h]
  | x :: l => by simp only [replay, replayFrom, replay_eq_from h l]

/-- **Skipping reduces to the strict log.** The entries `run` accepts are a
sublog of what was fetched, and replaying them strictly gives `run`'s state.
So every theorem about accepted logs holds of what a member runs. -/
theorem run_accepted (p : Primitives) (s₀ : State) :
    ∀ l : List Signed,
      replayFrom p s₀ (run p s₀ l).2 = .ok (run p s₀ l).1 ∧ (run p s₀ l).2.Sublist l
  | [] => ⟨rfl, List.Sublist.slnil⟩
  | x :: older => by
    obtain ⟨ih, sub⟩ := run_accepted p s₀ older
    simp only [run]
    split
    · rename_i t ht
      refine ⟨?_, sub.cons_cons x⟩
      simp [replayFrom, ih, ht]
    · exact ⟨ih, sub.cons x⟩

/-- **Agreement from a state.** Two members who start from one state, as a
newcomer and an old member do from the state a welcome carries, and who
reach the same log hash at the same position hold the same entries and the
same state, or `collideFrom` returns two different inputs with one hash.

The position is needed: from a state whose head has no known preimage, a log
one entry longer could end at the starting hash itself. Members can compare
positions, since every entry carries one. -/
theorem agree_or_collide_from (p : Primitives) (s₀ : State) :
    ∀ (l l' : List Signed) (s t : State), replayFrom p s₀ l = .ok s →
      replayFrom p s₀ l' = .ok t → s.head = t.head → s.position = t.position →
      (l.map Signed.entry = l'.map Signed.entry ∧ s = t) ∨
        ∃ x y, collideFrom (l.map Signed.entry) (l'.map Signed.entry) = some (x, y) ∧
          x ≠ y ∧ p.hash x = p.hash y
  | [], [], s, t, hs, ht, _, _ => by
    cases hs; cases ht
    exact .inl ⟨rfl, rfl⟩
  | [], y :: l', s, t, hs, ht, _, pos => by
    have a := replayFrom_position hs
    have b := replayFrom_position ht
    simp only [List.length_nil, List.length_cons] at a b
    omega
  | x :: l, [], s, t, hs, ht, _, pos => by
    have a := replayFrom_position hs
    have b := replayFrom_position ht
    simp only [List.length_nil, List.length_cons] at a b
    omega
  | x :: l, y :: l', s, t, hs, ht, same, pos => by
    obtain ⟨s', rs, hs⟩ := replayFrom_cons hs
    obtain ⟨t', rt, ht⟩ := replayFrom_cons ht
    have ps := step_position hs
    have pt := step_position ht
    obtain ⟨okx, _, _, px, _, _, _, _, _, _, es⟩ := step_ok hs
    obtain ⟨oky, _, _, py, _, _, _, _, _, _, et⟩ := step_ok ht
    have heads : p.hash x.entry.hashed = p.hash y.entry.hashed := by
      rw [es, et] at same; exact same
    by_cases h : x.entry.hashed = y.entry.hashed
    · have e := Entry.hashed_injective okx oky h
      have prior : s'.head = t'.head := by rw [← px, ← py, e]
      have prior_pos : s'.position = t'.position := by omega
      rcases agree_or_collide_from p s₀ l l' s' t' rs rt prior prior_pos with ⟨m, q⟩ | ⟨u, v, c, r⟩
      · subst q
        exact .inl ⟨by simp [e, m], step_entry e hs ht⟩
      · exact .inr ⟨u, v, by simpa [collideFrom, h] using c, r⟩
    · exact .inr ⟨_, _, by simp [collideFrom, h], h, heads⟩

/-- **Agreement for what members run.** Two members who found rooms from
setups, run the logs they fetched, skipping what they refuse, and hold the
same log hash: their setups, the entries they accepted and their states are
the same, or `collide` names a collision among the accepted entries. -/
theorem agree_or_collide_run (p : Primitives) {a b : Setup} {s₀ t₀ : State}
    (ha : start p a = .ok s₀) (hb : start p b = .ok t₀) (l l' : List Signed)
    (same : (run p s₀ l).1.head = (run p t₀ l').1.head) :
    (a = b ∧ (run p s₀ l).2.map Signed.entry = (run p t₀ l').2.map Signed.entry ∧
        (run p s₀ l).1 = (run p t₀ l').1) ∨
      ∃ x y, collide a b ((run p s₀ l).2.map Signed.entry)
          ((run p t₀ l').2.map Signed.entry) = some (x, y) ∧ x ≠ y ∧ p.hash x = p.hash y := by
  have rs := (run_accepted p s₀ l).1
  have rt := (run_accepted p t₀ l').1
  rw [← replay_eq_from ha] at rs
  rw [← replay_eq_from hb] at rt
  exact agree_or_collide p a b _ _ _ _ rs rt same

/-! ## The roster -/

/-- What every accepted log keeps true of the roster. -/
structure Sound (s : State) : Prop where
  /-- A number names one member. -/
  distinct : (s.roster.map Member.number).Nodup
  /-- Numbers from `next` on are unused. -/
  fresh : ∀ m ∈ s.roster, m.number < s.next
  /-- Someone can change the membership. -/
  governed : ∃ m ∈ s.roster, m.role = .admin
  /-- A key change still fits one entry. -/
  small : s.roster.length ≤ maxMembers

theorem mem_enrol {m : Member} : ∀ {n : Nat} {l : List Newcomer}, m ∈ enrol n l →
    n ≤ m.number ∧ m.number < n + l.length
  | _, [], h => by simp [enrol] at h
  | n, a :: l, h => by
    rcases List.mem_cons.1 h with rfl | h
    · simp
    · have := mem_enrol h
      simp only [List.length_cons]; omega

theorem enrol_distinct : ∀ (n : Nat) (l : List Newcomer),
    ((enrol n l).map Member.number).Nodup
  | _, [] => by simp [enrol]
  | n, a :: l => by
    simp only [enrol, List.map_cons, List.nodup_cons]
    refine ⟨fun h => ?_, enrol_distinct _ _⟩
    obtain ⟨m, hm, e⟩ := List.mem_map.1 h
    have := (mem_enrol hm).1
    omega

theorem find_some {s : State} {n : Nat} {m : Member} (h : s.find n = some m) :
    m ∈ s.roster ∧ m.number = n := by
  unfold State.find at h
  exact ⟨List.mem_of_find?_eq_some h, by simpa using List.find?_some h⟩

theorem act_sound {s t : State} {author : Member} {b : Body} (hs : Sound s)
    (ha : author ∈ s.roster) (h : act s author b = .ok t) : Sound t := by
  cases b with
  | change removed added boxes =>
    simp only [act] at h
    split at h
    · cases h
    rename_i admin
    split at h
    · cases h
    split at h
    · cases h
    rename_i self
    split at h
    · cases h
    rename_i size
    split at h
    · cases h
    cases h
    refine ⟨?_, ?_, ⟨author, ?_, by simpa using admin⟩, by simpa using size⟩
    · simp only [List.map_append]
      rw [List.nodup_append]
      refine ⟨hs.distinct.sublist (List.filter_sublist.map _), enrol_distinct _ _, ?_⟩
      intro x hx y hy e
      obtain ⟨m, hm, rfl⟩ := List.mem_map.1 hx
      obtain ⟨m', hm', rfl⟩ := List.mem_map.1 hy
      have := hs.fresh m (List.mem_filter.1 hm).1
      have := (mem_enrol hm').1
      omega
    · intro m hm
      rcases List.mem_append.1 hm with hm | hm
      · have := hs.fresh m (List.mem_filter.1 hm).1
        simp only; omega
      · exact (mem_enrol hm).2
    · exact List.mem_append.2 (.inl (List.mem_filter.2 ⟨ha, by simpa using self⟩))
  | refresh sealing =>
    simp only [act] at h
    split at h
    · cases h
    cases h
    have same : ∀ m : Member,
        (if m.number = author.number then { m with sealing } else m : Member).number = m.number ∧
        (if m.number = author.number then { m with sealing } else m : Member).role = m.role := by
      intro m; split <;> simp
    refine ⟨?_, ?_, ?_, by simpa using hs.small⟩
    · simp only [List.map_map]
      rw [show (Member.number ∘ fun m : Member =>
        if m.number = author.number then { m with sealing } else m) = Member.number from
        funext fun m => (same m).1]
      exact hs.distinct
    · intro m hm
      obtain ⟨m', hm', rfl⟩ := List.mem_map.1 hm
      rw [(same m').1]; exact hs.fresh m' hm'
    · obtain ⟨m, hm, r⟩ := hs.governed
      exact ⟨_, List.mem_map.2 ⟨m, hm, rfl⟩, (same m).2.trans r⟩
  | post content => simp only [act] at h; cases h; exact hs

/-- **Every accepted log leaves a sound roster**: numbers are unique, unused
ones stay unused, an admin remains, and the room is within its limit. -/
theorem replay_sound {p : Primitives} {a : Setup} :
    ∀ {l : List Signed} {s : State}, replay p a l = .ok s → Sound s
  | [], s, h => by
    obtain ⟨_, rfl⟩ := start_ok h
    exact ⟨by simp, by simp, ⟨_, List.mem_singleton.2 rfl, rfl⟩, by simp [maxMembers]⟩
  | x :: l, t, h => by
    obtain ⟨s, hs, h⟩ := replay_cons h
    obtain ⟨_, _, _, _, _, author, u, hf, _, ha, rfl⟩ := step_ok h
    have := act_sound (replay_sound hs) (find_some hf).1 ha
    exact ⟨this.distinct, this.fresh, this.governed, this.small⟩

/-- A number that is used up and absent from the roster. -/
def Gone (s : State) (n : Nat) : Prop := n < s.next ∧ ∀ m ∈ s.roster, m.number ≠ n

/-- A change takes effect: everyone it removes is gone. -/
theorem removed_is_gone {p : Primitives} {s t : State} {x : Signed} {removed : List Nat}
    {added : List Newcomer} {boxes : Bytes} (hs : Sound s)
    (hb : x.entry.body = .change removed added boxes) (h : step p s x = .ok t) :
    ∀ n ∈ removed, Gone t n := by
  intro n hn
  obtain ⟨_, _, _, _, _, author, u, _, _, ha, rfl⟩ := step_ok h
  rw [hb] at ha
  simp only [act] at ha
  split at ha
  · cases ha
  split at ha
  · cases ha
  rename_i known
  split at ha
  · cases ha
  split at ha
  · cases ha
  split at ha
  · cases ha
  cases ha
  have used : n < s.next := by
    cases hf : s.find n with
    | none => exact absurd ⟨n, hn, hf⟩ known
    | some m => have := find_some hf; exact this.2 ▸ hs.fresh m this.1
  refine ⟨by simp only; omega, fun m hm e => ?_⟩
  rcases List.mem_append.1 hm with hm | hm
  · have := (List.mem_filter.1 hm).2
    simp only [decide_not, Bool.not_eq_eq_eq_not, Bool.not_true, decide_eq_false_iff_not] at this
    exact this (e ▸ hn)
  · have := (mem_enrol hm).1; omega

/-- **A removed member stays out.** No later entry brings its number back, so
nothing it signs is accepted again under that number. -/
theorem gone_stays_gone {p : Primitives} {s t : State} {x : Signed} {n : Nat} (hg : Gone s n)
    (h : step p s x = .ok t) : Gone t n ∧ x.entry.author ≠ n := by
  obtain ⟨_, _, _, _, _, author, u, hf, _, ha, rfl⟩ := step_ok h
  have who := find_some hf
  refine ⟨?_, fun e => hg.2 author who.1 (who.2.trans e)⟩
  cases hb : x.entry.body with
  | change removed added boxes =>
    rw [hb] at ha
    simp only [act] at ha
    split at ha
    · cases ha
    split at ha
    · cases ha
    split at ha
    · cases ha
    split at ha
    · cases ha
    split at ha
    · cases ha
    cases ha
    have := hg.1
    refine ⟨by simp only; omega, fun m hm => ?_⟩
    rcases List.mem_append.1 hm with hm | hm
    · exact hg.2 m (List.mem_filter.1 hm).1
    · have := (mem_enrol hm).1; omega
  | refresh sealing =>
    rw [hb] at ha
    simp only [act] at ha
    split at ha
    · cases ha
    cases ha
    refine ⟨hg.1, fun m hm => ?_⟩
    obtain ⟨m', hm', rfl⟩ := List.mem_map.1 hm
    have := hg.2 m' hm'
    split <;> exact this
  | post content => rw [hb] at ha; simp only [act] at ha; cases ha; exact hg

/-! ## The roster under skipping -/

/-- One accepted entry keeps the roster sound. -/
theorem step_sound {p : Primitives} {s t : State} {x : Signed} (hs : Sound s)
    (h : step p s x = .ok t) : Sound t := by
  obtain ⟨_, _, _, _, _, author, u, hf, _, ha, rfl⟩ := step_ok h
  have := act_sound hs (find_some hf).1 ha
  exact ⟨this.distinct, this.fresh, this.governed, this.small⟩

/-- **What a member runs stays sound.** From a sound state, a joining
newcomer's included, skipping junk never leaves an unsound roster. -/
theorem run_sound {p : Primitives} {s₀ : State} (hs : Sound s₀) :
    ∀ l : List Signed, Sound (run p s₀ l).1
  | [] => hs
  | x :: older => by
    simp only [run]
    split
    · rename_i t ht; exact step_sound (run_sound hs older) ht
    · exact run_sound hs older

/-- **Gone stays gone under skipping.** A number that is gone stays gone
whatever a member runs, and no entry it accepts is credited to it. -/
theorem run_gone {p : Primitives} {s₀ : State} {n : Nat} (hg : Gone s₀ n) :
    ∀ l : List Signed, Gone (run p s₀ l).1 n ∧ ∀ x ∈ (run p s₀ l).2, x.entry.author ≠ n
  | [] => ⟨hg, by simp [run]⟩
  | x :: older => by
    obtain ⟨g, a⟩ := run_gone hg older
    simp only [run]
    split
    · rename_i t ht
      obtain ⟨g', ax⟩ := gone_stays_gone g ht
      refine ⟨g', ?_⟩
      intro y hy
      rcases List.mem_cons.1 hy with rfl | hy
      · exact ax
      · exact a y hy
    · exact ⟨g, a⟩

end Pondline.Room
