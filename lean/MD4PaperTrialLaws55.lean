import MD4Probability55
import Mathlib.MeasureTheory.Measure.Real
import Mathlib.Tactic.NormNum
import Mathlib.Tactic.Positivity
import Mathlib.Tactic.Ring
import Mathlib.Tactic.Linarith

set_option autoImplicit false
set_option Elab.async false

/-! Explicit conditional paper laws. No hypothesis about actual MD4 output
bits, related candidates or OS sampling is asserted here. The expected-work
statement charges additional trials after the initial tail check. -/
namespace Cryptopals.MD4PaperTrialLaws55

open MeasureTheory
open scoped BigOperators

theorem adaptive_mass_tail (mass : Nat → ℝ) (count : Nat) (ratio : ℝ)
    (nonnegative : 0 ≤ ratio) (initial : mass 0 ≤ 1)
    (step : ∀ k < count, mass (k + 1) ≤ ratio * mass k) :
    mass count ≤ ratio ^ count := by
  have bounded : ∀ k ≤ count, mass k ≤ ratio ^ k := by
    intro k
    induction k with
    | zero => intro _; simpa only [pow_zero] using initial
    | succ k ih =>
        intro within
        calc
          mass (k + 1) ≤ ratio * mass k := step k (by omega)
          _ ≤ ratio * ratio ^ k := mul_le_mul_of_nonneg_left (ih (by omega)) nonnegative
          _ = ratio ^ (k + 1) := by rw [pow_succ]; ring
  exact bounded count le_rfl

theorem adaptive_prefix_tail {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P] (events : Nat → Set Ω)
    (count : Nat) (ratio : ℝ) (nonnegative : 0 ≤ ratio)
    (initial : events 0 = Set.univ)
    (step : ∀ k < count, P.real (events (k + 1)) ≤ ratio * P.real (events k)) :
    P.real (events count) ≤ ratio ^ count := by
  apply adaptive_mass_tail (fun k => P.real (events k)) count ratio nonnegative _ step
  simp [initial, measureReal_def]

theorem budget_ratio (failure total attempts bits : Nat) (positive : 0 < total)
    (budget : Reliability.MeetsFailureBound failure total attempts bits) :
    ((failure : ℝ) / total) ^ attempts ≤ (1 : ℝ) / 2 ^ bits := by
  unfold Reliability.MeetsFailureBound at budget
  have transferred : (failure : ℝ) ^ attempts * 2 ^ bits ≤ (total : ℝ) ^ attempts := by
    exact_mod_cast budget
  rw [div_pow]
  apply (div_le_iff₀ (by positivity)).mpr
  rw [show (1 : ℝ) / 2 ^ bits * (total : ℝ) ^ attempts = (total : ℝ) ^ attempts / 2 ^ bits by ring]
  exact (le_div_iff₀ (by positivity)).mpr transferred

theorem wang_ratio_4282 : ((1003 : ℝ) / 1024) ^ 4282 ≤ (1 : ℝ) / 2 ^ 128 :=
  budget_ratio _ _ _ _ (by decide) Reliability.wang_4282_meets

theorem naito_ratio_309 : ((3 : ℝ) / 4) ^ 309 ≤ (1 : ℝ) / 2 ^ 128 :=
  budget_ratio _ _ _ _ (by decide) Reliability.corrected_309_meets

theorem wang_conditional_4282 {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P] (events : Nat → Set Ω)
    (initial : events 0 = Set.univ)
    (step : ∀ k < 4282, P.real (events (k + 1)) ≤ (1003 / 1024 : ℝ) * P.real (events k)) :
    P.real (events 4282) ≤ (1 : ℝ) / 2 ^ 128 :=
  (adaptive_prefix_tail P events 4282 (1003 / 1024) (by positivity) initial step).trans wang_ratio_4282

theorem naito_conditional_309 {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P] (events : Nat → Set Ω)
    (initial : events 0 = Set.univ)
    (step : ∀ k < 309, P.real (events (k + 1)) ≤ (3 / 4 : ℝ) * P.real (events k)) :
    P.real (events 309) ≤ (1 : ℝ) / 2 ^ 128 :=
  (adaptive_prefix_tail P events 309 (3 / 4) (by positivity) initial step).trans naito_ratio_309

theorem naito_conditional_inner {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P] (events : Nat → Set Ω)
    (initial : events 0 = Set.univ)
    (step : ∀ k < 2 ^ 19, P.real (events (k + 1)) ≤ (3 / 4 : ℝ) * P.real (events k)) :
    P.real (events (2 ^ 19)) ≤ (1 : ℝ) / 2 ^ 128 :=
  (adaptive_prefix_tail P events (2 ^ 19) (3 / 4) (by positivity) initial step).trans
    (budget_ratio _ _ _ _ (by decide) MD4Collision.naito_inner_search_bound)

theorem geometric_extra_sum (cap : Nat) :
    (∑ k ∈ Finset.range cap, (3 / 4 : ℝ) ^ (k + 1)) = 3 * (1 - (3 / 4 : ℝ) ^ cap) := by
  induction cap with
  | zero => simp
  | succ cap ih => rw [Finset.sum_range_succ, ih, pow_succ]; ring

theorem capped_extra_mass_sum (mass : Nat → ℝ) (cap : Nat) (initial : mass 0 ≤ 1)
    (step : ∀ k < cap, mass (k + 1) ≤ (3 / 4 : ℝ) * mass k) :
    (∑ k ∈ Finset.range cap, mass (k + 1)) ≤ 3 := by
  calc
    (∑ k ∈ Finset.range cap, mass (k + 1)) ≤ ∑ k ∈ Finset.range cap, (3 / 4 : ℝ) ^ (k + 1) := by
      apply Finset.sum_le_sum
      intro k within
      exact adaptive_mass_tail mass (k + 1) (3 / 4) (by positivity) initial
        (fun j before => step j (by have bound := Finset.mem_range.mp within; omega))
    _ = 3 * (1 - (3 / 4 : ℝ) ^ cap) := geometric_extra_sum cap
    _ ≤ 3 := by have nonnegative := pow_nonneg (by norm_num : (0 : ℝ) ≤ 3 / 4) cap; linarith

theorem count_indicator_sum (count cap : Nat) (bounded : count ≤ cap) :
    (∑ k ∈ Finset.range cap, if k < count then (1 : ℝ) else 0) = count := by
  have filtered : (Finset.range cap).filter (fun k => k < count) = Finset.range count := by
    ext k
    simp only [Finset.mem_filter, Finset.mem_range]
    omega
  rw [← Finset.sum_filter, filtered]
  simp

theorem weighted_count_tail_sum {Ω : Type*} [Fintype Ω] (weights : Ω → ℝ)
    (counts : Ω → Nat) (cap : Nat) (bounded : ∀ ω, counts ω ≤ cap) :
    (∑ ω, weights ω * (counts ω : ℝ)) =
      ∑ k ∈ Finset.range cap, ∑ ω, if k < counts ω then weights ω else 0 := by
  classical
  calc
    (∑ ω, weights ω * (counts ω : ℝ)) =
        ∑ ω, weights ω * (∑ k ∈ Finset.range cap, if k < counts ω then (1 : ℝ) else 0) := by
      apply Finset.sum_congr rfl
      intro ω _
      rw [count_indicator_sum _ _ (bounded ω)]
    _ = ∑ ω, ∑ k ∈ Finset.range cap, if k < counts ω then weights ω else 0 := by
      apply Finset.sum_congr rfl
      intro ω _
      rw [Finset.mul_sum]
      apply Finset.sum_congr rfl
      intro k _
      split <;> simp
    _ = _ := Finset.sum_comm

noncomputable def countTail {Ω : Type*} [Fintype Ω] (weights : Ω → ℝ) (counts : Ω → Nat) (stage : Nat) : ℝ :=
  ∑ ω, if stage ≤ counts ω then weights ω else 0

structure FiniteLaw (Ω : Type*) [Fintype Ω] where
  weights : Ω → ℝ
  nonnegative : ∀ ω, 0 ≤ weights ω
  normalized : (∑ ω, weights ω) = 1

theorem weighted_expected_extra_bound {Ω : Type*} [Fintype Ω] (law : FiniteLaw Ω)
    (counts : Ω → Nat) (cap : Nat) (bounded : ∀ ω, counts ω ≤ cap)
    (step : ∀ k < cap, countTail law.weights counts (k + 1) ≤ (3 / 4 : ℝ) * countTail law.weights counts k) :
    (∑ ω, law.weights ω * (counts ω : ℝ)) ≤ 3 := by
  rw [weighted_count_tail_sum law.weights counts cap bounded]
  have initial : countTail law.weights counts 0 ≤ 1 := by
    simp only [countTail, Nat.zero_le, ↓reduceIte, law.normalized, le_refl]
  simpa only [countTail, Nat.succ_le_iff] using capped_extra_mass_sum (countTail law.weights counts) cap initial step

theorem weighted_expected_work_bound {Ω : Type*} [Fintype Ω] (law : FiniteLaw Ω)
    (counts : Ω → Nat) (cap : Nat) (bounded : ∀ ω, counts ω ≤ cap)
    (step : ∀ k < cap, countTail law.weights counts (k + 1) ≤ (3 / 4 : ℝ) * countTail law.weights counts k)
    (work : Ω → ℝ) (overhead : Nat)
    (priced : ∀ ω, work ω ≤ 87 + 8 * (counts ω : ℝ) + overhead) :
    (∑ ω, law.weights ω * work ω) ≤ 111 + overhead := by
  classical
  have extra := weighted_expected_extra_bound law counts cap bounded step
  have average : (∑ ω, law.weights ω * work ω) ≤
      ∑ ω, ((87 + (overhead : ℝ)) * law.weights ω + 8 * (law.weights ω * (counts ω : ℝ))) := by
    apply Finset.sum_le_sum
    intro ω _
    calc
      law.weights ω * work ω ≤ law.weights ω * (87 + 8 * (counts ω : ℝ) + overhead) :=
        mul_le_mul_of_nonneg_left (priced ω) (law.nonnegative ω)
      _ = (87 + (overhead : ℝ)) * law.weights ω + 8 * (law.weights ω * (counts ω : ℝ)) := by ring
  simp only [Finset.sum_add_distrib, ← Finset.mul_sum, law.normalized, mul_one] at average
  linarith

theorem weighted_expected_work_less_three {Ω : Type*} [Fintype Ω] (law : FiniteLaw Ω)
    (counts : Ω → Nat) (cap : Nat) (bounded : ∀ ω, counts ω ≤ cap)
    (step : ∀ k < cap, countTail law.weights counts (k + 1) ≤ (3 / 4 : ℝ) * countTail law.weights counts k)
    (work : Ω → ℝ) (overhead : Nat) (small : overhead < 33)
    (priced : ∀ ω, work ω ≤ 87 + 8 * (counts ω : ℝ) + overhead) :
    (∑ ω, law.weights ω * work ω) < 3 * 48 := by
  have average := weighted_expected_work_bound law counts cap bounded step work overhead priced
  have smallReal : (overhead : ℝ) < 33 := by exact_mod_cast small
  linarith

end Cryptopals.MD4PaperTrialLaws55
