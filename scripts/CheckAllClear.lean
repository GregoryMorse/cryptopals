import CheckFiniteValidation

/-!
A secondary, joint zero-failure calculation for two fixed sample sizes.
A claim is made only if *both* samples have zero observed failures.
The primary procedure in CheckFiniteValidation reports on every outcome.
-/

set_option autoImplicit false

namespace Cryptopals.AllClear

open Finset FiniteValidation
noncomputable section

variable {Ω : Type} [Fintype Ω] {w : Ω → ℝ} {bad other : ℕ → Ω → Bool}
  {p q : ℝ} {n m : ℕ}

/-- An observation may conservatively count an ambiguous outcome as a
    failure. The rule makes no claim after even one observed failure. -/
def accepted (a b : Ω → ℕ) := univ.filter (fun x => a x = 0 ∧ b x = 0)

theorem clean_mass (law : TrialLaw w bad p n) (event : Finset Ω)
    (clean : ∀ x ∈ event, count bad n x = 0) : mass w event ≤ (1-p)^n := by
  have sub : event ⊆ atMost bad n 0 :=
    fun x hx => mem_filter.mpr ⟨mem_univ _,(clean x hx).le⟩
  have le : mass w event ≤ mass w (atMost bad n 0) :=
    sum_le_sum_of_subset_of_nonneg sub (fun y _ _ => law.nonnegative y)
  rw [count_law law n le_rfl] at le
  simpa [cdf,term] using le

/-- If either population misses its target, declaring both successful
    requires a clean sample from that population. This is an intersection,
    so no independence or error split between populations is required. -/
theorem joint (law : TrialLaw w bad p n) (law' : TrialLaw w other q m)
    (a b : Ω → ℕ) (over : ∀ x, count bad n x ≤ a x)
    (over' : ∀ x, count other m x ≤ b x)
    (s t : ℝ) (miss : 1-p ≤ s ∨ 1-q ≤ t) :
    mass w (accepted a b) ≤ max (s^n) (t^m) := by
  rcases miss with left | right
  · have sub := clean_mass law (accepted a b) (fun x hx =>
      Nat.eq_zero_of_le_zero ((over x).trans (mem_filter.mp hx).2.1.le))
    exact (sub.trans (pow_le_pow_left₀ (sub_nonneg.mpr law.hi) left n)).trans (le_max_left _ _)
  · have sub := clean_mass law' (accepted a b) (fun x hx =>
      Nat.eq_zero_of_le_zero ((over' x).trans (mem_filter.mp hx).2.2.le))
    exact (sub.trans (pow_le_pow_left₀ (sub_nonneg.mpr law'.hi) right m)).trans (le_max_right _ _)

/-- Exact size bound at the requested 19-in-20 benchmark, including
    equality in the null hypothesis. -/
theorem nineteen_of_twenty (law : TrialLaw w bad p 128) (law' : TrialLaw w other q 64)
    (a b : Ω → ℕ) (over : ∀ x, count bad 128 x ≤ a x)
    (over' : ∀ x, count other 64 x ≤ b x)
    (miss : 1/20 ≤ p ∨ 1/20 ≤ q) :
    mass w (accepted a b) ≤ (19/20 : ℝ)^64 := by
  have weak : 1-p ≤ 19/20 ∨ 1-q ≤ 19/20 := by
    rcases miss with h | h
    · left; linarith
    · right; linarith
  apply (joint law law' a b over over' _ _ weak).trans
  exact max_le (by norm_num) le_rfl

theorem error_decimal :
    (37524/1000000 : ℝ) < (19/20 : ℝ)^64 ∧
    (19/20 : ℝ)^64 < 37525/1000000 ∧ (37525/1000000 : ℝ) < 1/20 := by
  norm_num

/-- The weaker of the two exponents cannot be improved from the trial
    laws alone. With an infallible first group and exact counts, the
    acceptance probability is exactly the second group's zero tail. -/
theorem boundary (law : TrialLaw w other q 64)
    (perfect : ∀ x, count bad 128 x = 0) (edge : q = 1/20) :
    mass w (accepted (count bad 128) (count other 64)) = (19/20 : ℝ)^64 := by
  have eq : accepted (count bad 128) (count other 64) = atMost other 64 0 := by
    ext x
    simp [accepted,atMost,perfect x]
  rw [eq,count_law law 64 le_rfl,edge]
  norm_num [cdf,term]

#print axioms clean_mass
#print axioms joint
#print axioms nineteen_of_twenty
#print axioms error_decimal
#print axioms boundary

end
end Cryptopals.AllClear
