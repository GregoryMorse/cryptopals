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

/-- Largest success thresholds on the millionth grid whose clean tails
    are at most 5%. The next grid point exceeds the same error budget. -/
theorem grid_limits :
    ((976867/1000000 : ℝ)^128 ≤ 1/20 ∧ 1/20 < (976868/1000000 : ℝ)^128) ∧
    ((954270/1000000 : ℝ)^64 ≤ 1/20 ∧ 1/20 < (954271/1000000 : ℝ)^64) := by
  norm_num

/-- A lower confidence limit is zero on *every* other outcome, even
    when one of the groups recorded no failures. -/
def lower (a b : Ω → ℕ) (s : ℝ) (x : Ω) : ℝ :=
  if a x = 0 ∧ b x = 0 then s else 0

def overstated (a b : Ω → ℕ) (s t p q : ℝ) :=
  univ.filter (fun x => 1-p < lower a b s x ∨ 1-q < lower a b t x)

/-- A simultaneous confidence procedure on the whole sample space.
    Its error is controlled by the larger zero tail. -/
theorem lower_coverage (law : TrialLaw w bad p n) (law' : TrialLaw w other q m)
    (a b : Ω → ℕ) (over : ∀ x, count bad n x ≤ a x)
    (over' : ∀ x, count other m x ≤ b x)
    {s t α : ℝ} (level : 0 ≤ α) (left : s^n ≤ α) (right : t^m ≤ α) :
    mass w (overstated a b s t p q) ≤ α := by
  have clean : ∀ x ∈ overstated a b s t p q,
      (a x = 0 ∧ b x = 0) ∧ (1-p ≤ s ∨ 1-q ≤ t) := by
    intro x hx
    have err := (mem_filter.mp hx).2
    by_cases zero : a x = 0 ∧ b x = 0
    · simp only [lower,ite_eq_left zero] at err
      exact ⟨zero,err.imp le_of_lt le_of_lt⟩
    · simp only [lower,ite_eq_right zero] at err
      exact False.elim (err.elim (not_lt_of_ge (sub_nonneg.mpr law.hi))
        (not_lt_of_ge (sub_nonneg.mpr law'.hi)))
  by_cases h : (overstated a b s t p q).Nonempty
  · obtain ⟨x,hx⟩ := h
    have sub : overstated a b s t p q ⊆ accepted a b := fun y hy =>
      mem_filter.mpr ⟨mem_univ _,(clean y hy).1⟩
    have le : mass w (overstated a b s t p q) ≤ mass w (accepted a b) :=
      sum_le_sum_of_subset_of_nonneg sub (fun y _ _ => law.nonnegative y)
    exact le.trans ((joint law law' a b over over' s t (clean x hx).2).trans (max_le left right))
  · rw [not_nonempty_iff_eq_empty.mp h]
    simpa [mass] using level

theorem observed_coverage (law : TrialLaw w bad p 128) (law' : TrialLaw w other q 64)
    (a b : Ω → ℕ) (over : ∀ x, count bad 128 x ≤ a x)
    (over' : ∀ x, count other 64 x ≤ b x) :
    mass w (overstated a b (976867/1000000) (954270/1000000) p q) ≤ 1/20 :=
  lower_coverage law law' a b over over' (by norm_num) grid_limits.1.1 grid_limits.2.1

#print axioms clean_mass
#print axioms joint
#print axioms nineteen_of_twenty
#print axioms error_decimal
#print axioms boundary
#print axioms grid_limits
#print axioms lower_coverage
#print axioms observed_coverage

end
end Cryptopals.AllClear
