import SEAObservationStepMeaning

set_option autoImplicit false
set_option Elab.async false

/-! One original-input all-outcome bound for fast observation, optional
exact fallback/independent check and certification. The actual selected
auxiliary bounds every reached candidate; no successful proposal, cheap
residue callback or externally supplied candidate-size trace is assumed. -/
namespace Cryptopals.SEAObservationStepWork

open SEAObservationStepContext SEAObservationStepProgram SEAObservationStepMeaning SchoofPrimeResidue

variable {p : Nat} [Fact (Nat.Prime p)]

attribute [local irreducible] SEAObservationStepContext.fast SEAObservationStepContext.exact
  SEAObservationStepContext.fastBudget SEAObservationStepContext.exactBudget
  SEAObservationStepContext.certificationBudget

noncomputable def budget (config : Configuration p) (step : Auxiliary p) : Nat :=
  fastBudget config step + exactBudget config step + certificationBudget step.ell + 8

theorem candidate_bits (config : Configuration p) (step : Auxiliary p) (values : List Int)
    (sound : Candidates config step values) :
    ∀ value ∈ values, value.natAbs.size ≤ step.ell.size := by
  intro value member
  exact SchoofCrtStepWork.canonical_bits _ _ _ (sound.2.2.2.2 value member) (Nat.le_refl _)

theorem with_exact_cost (config : Configuration p) (step : Auxiliary p)
    (prefixWork : Nat) (proposal : Option (List Int))
    (sound : Candidates config step (proposal.getD [residue config step])) :
    (withExact config step prefixWork proposal).work + (withExact config step prefixWork proposal).retained ≤
      prefixWork + exactBudget config step + certificationBudget step.ell + 6 := by
  have manual := exact_complete_cost config step
  have certification := bounded_certification_cost config.csharp step.ell (auxiliary_positive step)
    (residue config step) (proposal.getD [residue config step]) (residue_bits config step)
    (candidate_bits config step _ sound) sound.2.2.1
  have natural := Int.toNat_of_nonneg (residue_canonical config step).1
  by_cases checked : config.verifyObservations = true
  · simp only [withExact, exact_result, natural, checked, ite_true]
    omega
  · simp only [withExact, exact_result, natural, checked, Bool.false_eq_true, ite_false]
    omega

theorem with_exact_prefix_paid (config : Configuration p) (step : Auxiliary p)
    (prefixWork : Nat) (proposal : Option (List Int)) :
    prefixWork ≤ (withExact config step prefixWork proposal).work := by
  unfold withExact
  dsimp only
  split
  · dsimp only; omega
  · split <;> dsimp only <;> omega

theorem with_exact_tree_retained (config : Configuration p) (step : Auxiliary p)
    (prefixWork : Nat) (proposal : Option (List Int)) :
    (withExact config step prefixWork proposal).retained = (SEAObservationStepContext.exact config step).retained := by
  unfold withExact
  dsimp only
  split
  · rfl
  · split <;> rfl

theorem complete_cost (config : Configuration p) (step : Auxiliary p) (ordinary : Bool) :
    (compute config step ordinary).work + (compute config step ordinary).retained ≤ budget config step := by
  have attempted := fast_complete_cost config step ordinary
  unfold compute
  dsimp only
  split
  · dsimp only
    unfold budget
    omega
  · have paid := with_exact_cost config step (fast config step ordinary).work none (singleton_good config step)
    unfold budget
    omega
  · rename_i value accepted
    have proposed := fast_good config step ordinary value accepted
    split
    · have paid := with_exact_cost config step (fast config step ordinary).work
        (some (SEAObservationFastProgram.observation step.ell value).candidates) proposed.2
      unfold budget
      omega
    · dsimp only
      unfold budget
      omega

theorem fast_prefix_paid (config : Configuration p) (step : Auxiliary p) (ordinary : Bool) :
    (fast config step ordinary).work ≤ (compute config step ordinary).work := by
  unfold compute
  dsimp only
  split
  · dsimp only; omega
  · exact with_exact_prefix_paid _ _ _ _
  · split
    · exact with_exact_prefix_paid _ _ _ _
    · dsimp only; omega

end Cryptopals.SEAObservationStepWork
