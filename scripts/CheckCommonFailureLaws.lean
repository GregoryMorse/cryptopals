import CommonFailure47
import CommonFailure48
import Mathlib.Basic.Real.Basic
import Mathlib.Tactic.Linarith
import Mathlib.Tactic.Positivity

/-!
Test the engineering target against perturbations of a finite input law.
Only the two existing common-event lower bounds enter these corollaries.
The calculation never treats separate attempts as independent experiments.
-/

set_option autoImplicit false

namespace Cryptopals.CommonFailureLaws

open FiniteCommonFailure

variable {α β : Type*}

noncomputable def target : ℝ := 1 / 2 ^ 128

/-- Used only for subsets of a nonempty population. -/
noncomputable def reference (population event : Finset α) : ℝ :=
  (event.card : ℝ) / population.card

/-- The first alternative follows from the indicated total variation bound.
The second holds for any mixture retaining at least 1 / 2^r of the old law.
No independence between the input and auxiliary randomness is required. -/
def Nearby (population : Finset α) (mass : Finset α → ℝ) (k r : ℕ) : Prop :=
  (∀ a ⊆ population, reference population a - mass a ≤ 1 / 2 ^ k - target) ∨
  (∀ a ⊆ population, reference population a ≤ 2 ^ r * mass a)

/-- The only assumption about the final output is containment of the common
event in whole failure. A different experiment needs its own containment proof. -/
def Obstruction (population : Finset α) (fails : α → β → Prop) (k r : ℕ) : Prop :=
  ∀ (mass : Finset α → ℝ) (wholeFailure : ℝ),
    mass (common population fails) ≤ wholeFailure →
    Nearby population mass k r → target < wholeFailure

theorem transfer {population : Finset α} {fails : α → β → Prop} {k r : ℕ}
    (split : k + r = 128)
    (lower : population.card < (common population fails).card * 2 ^ k) :
    Obstruction population fails k r := by
  let event := common population fails
  have inside : event ⊆ population := fun _ hx => (mem_common.mp hx).1
  have size : 0 < population.card := by
    by_contra! h
    have zero := Nat.eq_zero_of_le_zero ((Finset.card_le_card inside).trans h)
    change population.card < event.card * 2 ^ k at lower
    rw [zero, zero_mul] at lower
    exact Nat.not_lt_zero _ lower
  have rate : (1 : ℝ) / 2 ^ k < reference population event := by
    have pos : (0 : ℝ) < population.card := by exact_mod_cast size
    rw [reference, div_lt_div_iff₀ (by positivity) pos, one_mul]
    exact_mod_cast lower
  intro mass whole contains nearby
  change mass event ≤ whole at contains
  rcases nearby with close | retained
  · have bound := close event inside
    linarith only [rate, bound, contains]
  · have bound := retained event inside
    have scale : (2 : ℝ) ^ r * target = 1 / 2 ^ k := by
      rw [target, ← split, pow_add, mul_one_div, div_eq_div_iff (by positivity) (by positivity),
        one_mul, mul_comm]
    have strict := lt_of_lt_of_le rate bound
    rw [← scale] at strict
    exact lt_of_lt_of_le (lt_of_mul_lt_mul_left strict (by positivity)) contains

/-- A target-meeting law must have a witness event with a strictly larger
probability change than the available margin. -/
theorem variation_gap {population : Finset α} {fails : α → β → Prop} {k r : ℕ}
    (barrier : Obstruction population fails k r)
    {mass : Finset α → ℝ} {wholeFailure : ℝ}
    (contains : mass (common population fails) ≤ wholeFailure)
    (goal : wholeFailure ≤ target) :
    ∃ a ⊆ population, 1 / 2 ^ k - target < reference population a - mass a := by
  by_contra! h
  exact (not_lt_of_ge goal) (barrier mass wholeFailure contains (Or.inl h))

/-- In a mixture, the contribution of the reference component alone is a
lower bound on every event's new probability. This limits its weight. -/
theorem mixture_weight_lt {population : Finset α} {fails : α → β → Prop} {k r : ℕ}
    (barrier : Obstruction population fails k r)
    {mass : Finset α → ℝ} {wholeFailure weight : ℝ}
    (component : ∀ a ⊆ population, weight * reference population a ≤ mass a)
    (contains : mass (common population fails) ≤ wholeFailure)
    (goal : wholeFailure ≤ target) :
    weight < 1 / 2 ^ r := by
  by_contra! h
  apply (not_lt_of_ge goal) (barrier mass wholeFailure contains (Or.inr ?_))
  intro a ha
  have pos : 0 ≤ reference population a := by unfold reference; positivity
  have scaled := (mul_le_mul_of_nonneg_right h pos).trans (component a ha)
  rw [one_div, inv_mul_le_iff₀ (by positivity : 0 < (2 : ℝ) ^ r)] at scaled
  exact scaled

theorem challenge47 :
    Obstruction Finset.univ CommonFailure47.fails 88 40 :=
  transfer rfl CommonFailure47.simultaneous

open PaddingBlindingUnitGap48 in
theorem challenge48 (p q b cap : ℕ)
    (hp : p.Prime) (hq : q.Prime) (lp : 3 ≤ p) (lq : 3 ≤ q)
    (wide : 3 * b ≤ p * q) (bytes : p * q < 65536 * b)
    (large : 2 ^ 34 ≤ b) (budget : cap < 2 ^ 31)
    (population : Finset ℕ) (includes : units (p * q) ⊆ population)
    (bounded : population ⊆ Finset.range (p * q)) :
    Obstruction population (CommonFailure48.fails (p * q) b cap) 51 77 :=
  transfer rfl (CommonFailure48.simultaneous p q b cap 31 hp hq lp lq
    wide bytes large budget population includes bounded)

#print axioms transfer
#print axioms variation_gap
#print axioms mixture_weight_lt
#print axioms challenge47
#print axioms challenge48

end Cryptopals.CommonFailureLaws
