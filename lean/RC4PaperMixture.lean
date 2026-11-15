import Mathlib.Algebra.BigOperators.Group.Finset.Basic
import Mathlib.Tactic.FieldSimp
import Mathlib.Tactic.NormNum
import Mathlib.Tactic.Ring

/-! Exact finite-event and mixture algebra for the supporting RC4 papers.
The random-association components are hypotheses, not facts about RC4.
SAC 2011 Theorem 9 drops a factor N when simplifying its own mixture.
-/
namespace Cryptopals.RC4PaperMixture

open scoped BigOperators
noncomputable section

def eventMass {Ω : Type*} [Fintype Ω] (mass : Ω → ℚ) (event : Ω → Prop) : ℚ := by
  classical
  exact ∑ outcome, if event outcome then mass outcome else 0

theorem partition_event {Ω : Type*} [Fintype Ω]
    (mass : Ω → ℚ) (A B : Ω → Prop) :
    eventMass mass A = eventMass mass (fun outcome => A outcome ∧ B outcome) +
      eventMass mass (fun outcome => A outcome ∧ ¬B outcome) := by
  classical
  unfold eventMass
  rw [← Finset.sum_add_distrib]
  apply Finset.sum_congr rfl
  intro outcome _
  by_cases a : A outcome <;> by_cases b : B outcome <;> simp [a, b]

/-- This theorem uses the two component masses as explicit premises. -/
theorem mixture_of_component_masses {Ω : Type*} [Fintype Ω]
    (mass : Ω → ℚ) (A B : Ω → Prop) (p c q : ℚ)
    (joint : eventMass mass (fun outcome => A outcome ∧ B outcome) = p*c)
    (complement : eventMass mass (fun outcome => A outcome ∧ ¬B outcome) = (1-p)*q) :
    eventMass mass A = p*c+(1-p)*q := by
  rw [partition_event mass A B, joint, complement]

theorem corrected_keylength_mixture (N c : ℚ) (nonzero : N ≠ 0) :
    (1/N)*c+(1-1/N)*(1/N) = 1/N+(N*c-1)/N^2 := by
  field_simp
  ring

theorem printed_expression_difference (N c : ℚ) (nonzero : N ≠ 0) :
    ((1/N)*c+(1-1/N)*(1/N)) - (1/N+(c-1)/N^2) = c*(N-1)/N^2 := by
  field_simp
  ring

/-- The paper's stated seven-over-N illustration produces its positive
six-over-N-squared bias only with the corrected expression. -/
theorem seven_over_N_illustration :
    (1/256 : ℚ)*(7/256)+(1-1/256)*(1/256) = 1/256+6/256^2 := by
  norm_num

theorem printed_illustration_below_uniform :
    (1/256+(7/256-1)/256^2 : ℚ) < 1/256 := by
  norm_num

theorem printed_formula_conflicts_with_mixture :
    (1/256 : ℚ)*(7/256)+(1-1/256)*(1/256) ≠ 1/256+(7/256-1)/256^2 := by
  norm_num

end
end Cryptopals.RC4PaperMixture
