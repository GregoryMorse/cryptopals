import SEAObservationFastMeaning
import SEAObservationExactCertificationWork

set_option autoImplicit false
set_option Elab.async false

/-! Original-input configuration and uniform certification allowances for
one controller observation. The selected auxiliary remains the actual
typed prefix element; its field-size substitution is the R8/R9 boundary. -/
namespace Cryptopals.SEAObservationStepContext

open SEAEtaNewtonLayout SchoofPrimeResidue SchoofGeneralFrobenius

structure Configuration (p : Nat) [Fact (Nat.Prime p)] where
  csharp : Bool
  a : Int
  b : Int
  accepted : (SEAObservationCurveEntry.compute csharp p a b).accepted = true
  integerRelation : Bool
  verification : Nat
  route : Route
  verifyObservations : Bool

variable {p : Nat} [Fact (Nat.Prime p)]

noncomputable def trace (config : Configuration p) : Int := actualTrace p config.a config.b

noncomputable def residue (config : Configuration p) (step : Auxiliary p) : Int :=
  trace config % (step.ell : Int)

theorem auxiliary_positive (step : Auxiliary p) : 0 < step.ell := by
  have := step.positive
  change 0 < 2 * step.m + 1
  omega

theorem residue_canonical (config : Configuration p) (step : Auxiliary p) :
    0 ≤ residue config step ∧ residue config step < (step.ell : Int) :=
  SEAObservationExactCertificationWork.residue_canonical p config.a config.b step

theorem residue_bits (config : Configuration p) (step : Auxiliary p) :
    (residue config step).natAbs.size ≤ step.ell.size :=
  SchoofCrtStepWork.canonical_bits _ _ _ (residue_canonical config step) (Nat.le_refl _)

theorem certification_budget_count_mono (ell inputBits small large : Nat) (within : small ≤ large) :
    SEAObservationCertificationWork.budget ell inputBits small ≤
      SEAObservationCertificationWork.budget ell inputBits large := by
  unfold SEAObservationCertificationWork.budget SEAObservationMembershipWork.budget
    SEAObservationMembershipWork.scanBudget SEAObservationCanonicalWork.budget
    SEAObservationCanonicalWork.normalizationBudget SEAObservationDedupWork.budget
    SEAObservationDedupWork.loopBudget SEAObservationDedupWork.rowBudget
  gcongr

def certificationBudget (ell : Nat) : Nat :=
  SEAObservationCertificationWork.budget ell ell.size ell

theorem bounded_certification_cost (csharp : Bool) (ell : Nat) (positive : 0 < ell)
    (value : Int) (candidates : List Int) (hr : value.natAbs.size ≤ ell.size)
    (bounded : ∀ candidate ∈ candidates, candidate.natAbs.size ≤ ell.size)
    (count : candidates.length ≤ ell) :
    (SEAObservationCertificationWork.compute csharp ell value candidates).work ≤ certificationBudget ell :=
  (SEAObservationCertificationWork.complete_cost csharp ell ell.size positive value candidates hr bounded).trans
    (certification_budget_count_mono ell ell.size candidates.length ell count)

noncomputable def fast (config : Configuration p) (step : Auxiliary p) (ordinary : Bool) :
    SEAObservationFastProgram.Report :=
  SEAObservationFastProgram.compute config.csharp p step.ell config.a config.b
    config.integerRelation config.verification config.route config.verifyObservations ordinary

noncomputable def fastBudget (config : Configuration p) (step : Auxiliary p) : Nat :=
  SEAObservationFastWork.budget config.csharp p step.ell config.a config.b
    config.integerRelation config.verification config.route

noncomputable def exact (config : Configuration p) (step : Auxiliary p) : SchoofCounterResidueWork.Report :=
  SEAObservationExactCertificationWork.fresh config.csharp p config.a config.b config.accepted step

noncomputable def exactBudget (config : Configuration p) (step : Auxiliary p) : Nat :=
  SEAObservationExactCertificationWork.freshBudget config.csharp p config.a config.b config.accepted step

theorem fast_complete_cost (config : Configuration p) (step : Auxiliary p) (ordinary : Bool) :
    (fast config step ordinary).work ≤ fastBudget config step :=
  SEAObservationFastWork.complete_cost _ _ _ _ _ _ _ _ _ _

theorem exact_result (config : Configuration p) (step : Auxiliary p) :
    (exact config step).result = some ((residue config step).toNat) :=
  SEAObservationExactCertificationWork.fresh_exact config.csharp p config.a config.b config.accepted step

theorem exact_complete_cost (config : Configuration p) (step : Auxiliary p) :
    (exact config step).work + (exact config step).retained ≤ exactBudget config step :=
  SEAObservationExactCertificationWork.fresh_complete_cost config.csharp p config.a config.b config.accepted step

theorem fast_proposal (config : Configuration p) (step : Auxiliary p) (ordinary : Bool)
    (value : SEAObservationFastProgram.Value)
    (returned : (fast config step ordinary).result = some (some value)) :
    let observed := SEAObservationFastProgram.observation step.ell value
    observed.ell = (step.ell : Int) ∧ observed.candidates ≠ [] ∧ observed.candidates.Nodup ∧
      observed.candidates.length ≤ step.ell ∧ residue config step ∈ observed.candidates ∧
      ∀ candidate ∈ observed.candidates, 0 ≤ candidate ∧ candidate < (step.ell : Int) :=
  SEAObservationFastMeaning.returned_observation config.csharp p step.ell config.a config.b
    config.integerRelation config.verification config.route config.verifyObservations ordinary value returned

end Cryptopals.SEAObservationStepContext
