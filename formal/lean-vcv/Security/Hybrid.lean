import VCVio.CryptoFoundations.SignatureAlg.SigningOracle
import VCVio.OracleComp.EvalDist.Measure
import VCVio.OracleComp.EvalDist.AnswerMeasure
import VCVio.OracleComp.QueryTracking.LoggingOracle.Relabel

/-!
# A hybrid signature is as hard to forge as each of its halves

A room entry is signed twice, with libp521's P-521 Schnorr and with
ML-DSA-65, and a check needs both halves. (Pondline's pairwise identities
pair Schnorr on secp256k1 with ML-DSA-65 the same way, ADR-005 and ADR-021;
the theorem covers that too.) This file proves what that buys, for any two schemes over
the same messages: a forger against the pair is turned into a forger against
either half, with at least the same success. So an adversary who forges the
pair has broken both schemes, and the pair is at least as strong as the
stronger of the two.

Each reduction holds the other scheme's keys itself. It answers a signing
query by asking its own signing oracle for one half and signing the other
half locally, and it submits its half of the forgery. The signing queries it
makes are exactly the pair forger's, so a fresh message stays fresh.

Nothing about Schnorr or ML-DSA is assumed here; that is what the theorems
quantify over. What links this to the bytes Pondline signs is
`Pondline.Room.verified_of_writtenBy` in `formal/lean`.
-/

open OracleSpec OracleComp ENNReal

namespace Pondline.Security.Hybrid

variable {M PKa SKa Sa PKb SKb Sb : Type}

/-- Both key pairs, both signatures, and both checks. -/
def scheme (a : SignatureAlg ProbComp M PKa SKa Sa) (b : SignatureAlg ProbComp M PKb SKb Sb) :
    SignatureAlg ProbComp M (PKa × PKb) (SKa × SKb) (Sa × Sb) where
  keygen := do
    let (pa, sa) ← a.keygen
    let (pb, sb) ← b.keygen
    return ((pa, pb), (sa, sb))
  sign pk sk msg := do
    let σa ← a.sign pk.1 sk.1 msg
    let σb ← b.sign pk.2 sk.2 msg
    return (σa, σb)
  verify pk msg σ := do
    let va ← a.verify pk.1 msg σ.1
    let vb ← b.verify pk.2 msg σ.2
    return (va && vb)

/-! ## Answering the pair forger's queries with one signing oracle -/

/-- Signing queries for the pair, answered with `a`'s signing oracle and `b`'s
key, which the reduction holds. -/
def keepFirst (b : SignatureAlg ProbComp M PKb SKb Sb) (pb : PKb) (sb : SKb) :
    QueryImpl (unifSpec + (M →ₒ (Sa × Sb))) (OracleComp (unifSpec + (M →ₒ Sa))) := .mk fun
  | .inl t => (query (spec := unifSpec + (M →ₒ Sa)) (.inl t) : OracleComp _ (unifSpec.Range t))
  | .inr msg => do
    let σa ← (query (spec := unifSpec + (M →ₒ Sa)) (.inr msg) : OracleComp _ Sa)
    let σb ← (liftM (b.sign pb sb msg) : OracleComp (unifSpec + (M →ₒ Sa)) Sb)
    return (σa, σb)

/-- The same with `b`'s signing oracle and `a`'s key. `a` signs first, as in
`scheme`, so the two runs make their draws in the same order. -/
def keepSecond (a : SignatureAlg ProbComp M PKa SKa Sa) (pa : PKa) (sa : SKa) :
    QueryImpl (unifSpec + (M →ₒ (Sa × Sb))) (OracleComp (unifSpec + (M →ₒ Sb))) := .mk fun
  | .inl t => (query (spec := unifSpec + (M →ₒ Sb)) (.inl t) : OracleComp _ (unifSpec.Range t))
  | .inr msg => do
    let σa ← (liftM (a.sign pa sa msg) : OracleComp (unifSpec + (M →ₒ Sb)) Sa)
    let σb ← (query (spec := unifSpec + (M →ₒ Sb)) (.inr msg) : OracleComp _ Sb)
    return (σa, σb)

/-- The forger against `a`. -/
def forgeFirst (a : SignatureAlg ProbComp M PKa SKa Sa) (b : SignatureAlg ProbComp M PKb SKb Sb)
    (adv : (scheme a b).UnforgeableAdversary) : a.UnforgeableAdversary where
  main pa := do
    let (pb, sb) ← liftM b.keygen
    let (msg, σ) ← simulateQ (keepFirst b pb sb) (adv.main (pa, pb))
    return (msg, σ.1)

/-- The forger against `b`. -/
def forgeSecond (a : SignatureAlg ProbComp M PKa SKa Sa) (b : SignatureAlg ProbComp M PKb SKb Sb)
    (adv : (scheme a b).UnforgeableAdversary) : b.UnforgeableAdversary where
  main pb := do
    let (pa, sa) ← liftM a.keygen
    let (msg, σ) ← simulateQ (keepSecond a pa sa) (adv.main (pa, pb))
    return (msg, σ.2)

/-- One half of a signing-log entry. -/
def half {S : Type} (f : Sa × Sb → S) (e : (_ : M) × (Sa × Sb)) : (_ : M) × S := ⟨e.1, f e.2⟩

/-- One half of every entry of a signing log. -/
def halves {S : Type} (f : Sa × Sb → S) (log : QueryLog (M →ₒ (Sa × Sb))) : QueryLog (M →ₒ S) :=
  log.map (half f)

theorem wasQueried_halves [DecidableEq M] {S : Type} (f : Sa × Sb → S)
    (log : QueryLog (M →ₒ (Sa × Sb))) (msg : M) :
    (halves f log).wasQueried msg = log.wasQueried msg := by
  simp [halves, half, QueryLog.wasQueried_eq_decide_mem_map_fst, Function.comp_def]

/-- **The simulation is exact.** Running the pair forger through `keepFirst`
against `a`'s signing oracle is running it against the pair's signing oracle,
with each logged signature cut to its first half. -/
theorem run_keepFirst (a : SignatureAlg ProbComp M PKa SKa Sa)
    (b : SignatureAlg ProbComp M PKb SKb Sb) (pa : PKa) (sa : SKa) (pb : PKb) (sb : SKb)
    {α : Type} (oa : OracleComp (unifSpec + (M →ₒ (Sa × Sb))) α) :
    a.runWithSigningOracle pa sa (simulateQ (keepFirst b pb sb) oa) =
      Prod.map id (halves Prod.fst) <$>
        (scheme a b).runWithSigningOracle (pa, pb) (sa, sb) oa := by
  rw [SignatureAlg.runWithSigningOracle, ← QueryImpl.simulateQ_compose,
    SignatureAlg.runWithSigningOracle]
  refine QueryImpl.run_simulateQ_map_log (half Prod.fst) _ _ (fun t => ?_) oa
  rcases t with t | msg
  · simp [keepFirst]
  · simp only [QueryImpl.compose_apply, keepFirst, ← SignatureAlg.runWithSigningOracle_def]
    refine (SignatureAlg.runWithSigningOracle_signingQuery_bind a pa sa msg _).trans ?_
    simp [SignatureAlg.runWithSigningOracle_map, SignatureAlg.runWithSigningOracle_liftM,
      SignatureAlg.signingOracle, QueryImpl.withLogging_apply, half, scheme]

/-- The same for `keepSecond` and the second half. -/
theorem run_keepSecond (a : SignatureAlg ProbComp M PKa SKa Sa)
    (b : SignatureAlg ProbComp M PKb SKb Sb) (pa : PKa) (sa : SKa) (pb : PKb) (sb : SKb)
    {α : Type} (oa : OracleComp (unifSpec + (M →ₒ (Sa × Sb))) α) :
    b.runWithSigningOracle pb sb (simulateQ (keepSecond a pa sa) oa) =
      Prod.map id (halves Prod.snd) <$>
        (scheme a b).runWithSigningOracle (pa, pb) (sa, sb) oa := by
  rw [SignatureAlg.runWithSigningOracle, ← QueryImpl.simulateQ_compose,
    SignatureAlg.runWithSigningOracle]
  refine QueryImpl.run_simulateQ_map_log (half Prod.snd) _ _ (fun t => ?_) oa
  rcases t with t | msg
  · simp [keepSecond]
  · simp only [QueryImpl.compose_apply, keepSecond, ← SignatureAlg.runWithSigningOracle_def]
    rw [SignatureAlg.runWithSigningOracle_liftM_bind]
    have step : ∀ σa : Sa, b.runWithSigningOracle pb sb
        (do let σb ← (query (spec := unifSpec + (M →ₒ Sb)) (.inr msg) : OracleComp _ Sb)
            pure (σa, σb)) = _ :=
      fun σa => SignatureAlg.runWithSigningOracle_signingQuery_bind b pb sb msg _
    simp only [step]
    simp [SignatureAlg.signingOracle, QueryImpl.withLogging_apply, half, scheme]

/-! ## Security -/

@[simp] theorem scheme_keygen (a : SignatureAlg ProbComp M PKa SKa Sa)
    (b : SignatureAlg ProbComp M PKb SKb Sb) : (scheme a b).keygen = (do
      let (pa, sa) ← a.keygen
      let (pb, sb) ← b.keygen
      return ((pa, pb), (sa, sb))) := rfl

@[simp] theorem scheme_verify (a : SignatureAlg ProbComp M PKa SKa Sa)
    (b : SignatureAlg ProbComp M PKb SKb Sb) (pk : PKa × PKb) (msg : M) (σ : Sa × Sb) :
    (scheme a b).verify pk msg σ = (do
      let va ← a.verify pk.1 msg σ.1
      let vb ← b.verify pk.2 msg σ.2
      return (va && vb)) := rfl

/-- Checking one more half can only make the forger lose. -/
theorem checks_first (fresh va : Bool) (vb : ProbComp Bool) :
    𝒟[vb >>= fun x => pure (fresh && (va && x))] {true} ≤ 𝒟[((pure : Bool → ProbComp Bool) ∘ fresh.and) va] {true} := by
  cases fresh <;> cases va <;> simp [MeasureTheory.prob_le_one]

/-- **Forging the pair forges the first half.** The forger built by
`forgeFirst` wins against `a` at least as often as `adv` wins against the
pair. -/
theorem unforgeable_le_first (a : SignatureAlg ProbComp M PKa SKa Sa)
    (b : SignatureAlg ProbComp M PKb SKb Sb) (adv : (scheme a b).UnforgeableAdversary) :
    SignatureAlg.unforgeableAdvantage ProbCompRuntime.probComp adv ≤
      SignatureAlg.unforgeableAdvantage ProbCompRuntime.probComp (forgeFirst a b adv) := by
  rw [SignatureAlg.unforgeableAdvantage, SignatureAlg.unforgeableAdvantage,
    ProbCompRuntime.probComp_evalDist, ProbCompRuntime.probComp_evalDist]
  simp only [SignatureAlg.unforgeableExperiment, forgeFirst, scheme_keygen, scheme_verify,
    bind_assoc, SignatureAlg.runWithSigningOracle_liftM_bind, bind_pure_comp,
    SignatureAlg.runWithSigningOracle_map, run_keepFirst]
  simp only [map_eq_bind_pure_comp, bind_assoc, Function.comp_apply, pure_bind, Prod.map_fst, Prod.map_snd, id_eq, wasQueried_halves]
  refine evalDist_bind_apply_mono_of_support _ _ _ (measurableSet_singleton true) fun ka _ => ?_
  refine evalDist_bind_apply_mono_of_support _ _ _ (measurableSet_singleton true) fun kb _ => ?_
  refine evalDist_bind_apply_mono_of_support _ _ _ (measurableSet_singleton true) fun r _ => ?_
  refine evalDist_bind_apply_mono_of_support _ _ _ (measurableSet_singleton true) fun va _ => ?_
  exact checks_first _ _ _

/-- The first half's check runs and is ignored, so dropping it can only help
the forger. -/
theorem checks_second (fresh : Bool) (va vb : ProbComp Bool) :
    𝒟[va >>= fun x => vb >>= fun y => pure (fresh && (x && y))] {true} ≤
      𝒟[vb >>= ((pure : Bool → ProbComp Bool) ∘ fresh.and)] {true} := by
  calc _ ≤ 𝒟[va >>= fun _ => vb >>= fun y => pure (fresh && y)] {true} := by
        refine evalDist_bind_apply_mono_of_support _ _ _ (measurableSet_singleton true)
          fun x _ => evalDist_bind_apply_mono_of_support _ _ _ (measurableSet_singleton true)
            fun y _ => ?_
        cases fresh <;> cases x <;> cases y <;> simp
    _ = _ := by rw [OracleComp.evalDist_bind_const]; rfl

/-- **Forging the pair forges the second half.** The forger built by
`forgeSecond` wins against `b` at least as often as `adv` wins against the
pair. -/
theorem unforgeable_le_second (a : SignatureAlg ProbComp M PKa SKa Sa)
    (b : SignatureAlg ProbComp M PKb SKb Sb) (adv : (scheme a b).UnforgeableAdversary) :
    SignatureAlg.unforgeableAdvantage ProbCompRuntime.probComp adv ≤
      SignatureAlg.unforgeableAdvantage ProbCompRuntime.probComp (forgeSecond a b adv) := by
  rw [SignatureAlg.unforgeableAdvantage, SignatureAlg.unforgeableAdvantage,
    ProbCompRuntime.probComp_evalDist, ProbCompRuntime.probComp_evalDist]
  simp only [SignatureAlg.unforgeableExperiment, forgeSecond, scheme_keygen, scheme_verify,
    bind_assoc, SignatureAlg.runWithSigningOracle_liftM_bind, bind_pure_comp,
    SignatureAlg.runWithSigningOracle_map, run_keepSecond]
  simp only [map_eq_bind_pure_comp, bind_assoc, Function.comp_apply, pure_bind, Prod.map_fst,
    Prod.map_snd, id_eq, wasQueried_halves]
  rw [OracleComp.evalDist_bind_bind_swap a.keygen b.keygen]
  refine evalDist_bind_apply_mono_of_support _ _ _ (measurableSet_singleton true) fun kb _ => ?_
  refine evalDist_bind_apply_mono_of_support _ _ _ (measurableSet_singleton true) fun ka _ => ?_
  refine evalDist_bind_apply_mono_of_support _ _ _ (measurableSet_singleton true) fun r _ => ?_
  exact checks_second _ _ _

/-- **A hybrid forgery breaks both halves.** Whatever a forger's chance against
the pair, there is a forger against each half that does at least as well. -/
theorem unforgeable_le_min (a : SignatureAlg ProbComp M PKa SKa Sa)
    (b : SignatureAlg ProbComp M PKb SKb Sb) (adv : (scheme a b).UnforgeableAdversary) :
    SignatureAlg.unforgeableAdvantage ProbCompRuntime.probComp adv ≤
      min (SignatureAlg.unforgeableAdvantage ProbCompRuntime.probComp (forgeFirst a b adv))
        (SignatureAlg.unforgeableAdvantage ProbCompRuntime.probComp (forgeSecond a b adv)) :=
  le_min (unforgeable_le_first a b adv) (unforgeable_le_second a b adv)

end Pondline.Security.Hybrid
