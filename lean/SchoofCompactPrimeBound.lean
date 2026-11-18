import Mathlib.Analysis.Complex.ExponentialBounds
import Mathlib.Analysis.SpecialFunctions.Log.Monotone
import Mathlib.Data.Nat.Size
import Mathlib.Data.Nat.Sqrt
import Mathlib.NumberTheory.Chebyshev
import Mathlib.Tactic.Linarith
import Mathlib.Tactic.NormNum
import Mathlib.Tactic.Positivity

set_option autoImplicit false
set_option Elab.async false

/-! An explicit auxiliary-prime cutoff for the existing prime-product selector
invariants. Only ordinary prime density is used, including when the field
characteristic lies inside the cutoff. -/
namespace Cryptopals.SchoofCompactPrimeBound

private theorem log_two_precise :
    (693 : ℝ) / 1000 ≤ Real.log 2 ∧ Real.log 2 ≤ 694 / 1000 := by
  constructor
  · linarith [Real.log_two_gt_d9]
  · linarith [Real.log_two_lt_d9]

private theorem log_base : Real.log (1024 : ℝ) = 10 * Real.log 2 := by
  rw [show (1024 : ℝ) = 2 ^ 10 by norm_num, Real.log_pow]
  norm_num

private theorem sqrt_base : Real.sqrt (1024 : ℝ) = 32 := by
  rw [show (1024 : ℝ) = 32 ^ 2 by norm_num, Real.sqrt_sq (by norm_num)]

private theorem log_budget (x : ℝ) (large : 1024 ≤ x) :
    Real.log x ≤ (347 / 1600 : ℝ) * Real.sqrt x := by
  have basePositive : (0 : ℝ) < 1024 := by norm_num
  have baseLog : 2 ≤ Real.log (1024 : ℝ) := by
    rw [log_base]
    linarith [log_two_precise.1]
  have start := (Real.le_log_iff_exp_le basePositive).mp baseLog
  have ratio := Real.log_div_sqrt_antitoneOn start (start.trans large) large
  dsimp only at ratio
  rw [sqrt_base, log_base] at ratio
  have rootPositive : 0 < Real.sqrt x := Real.sqrt_pos.mpr (by linarith)
  exact (div_le_iff₀ rootPositive).mp (by linarith [log_two_precise.2])

private theorem log_successor_budget (x : ℝ) (large : 1024 ≤ x) :
    Real.log (x + 1) ≤ x / 125 := by
  have positive : 0 < x := by linarith
  have compared := Real.log_le_log (show 0 < x + 1 by linarith) (show x + 1 ≤ 2 * x by linarith)
  rw [Real.log_mul (by norm_num : (2 : ℝ) ≠ 0) positive.ne'] at compared
  have rootLarge : 32 ≤ Real.sqrt x := by
    simpa only [sqrt_base] using Real.sqrt_le_sqrt large
  have rootBound : 32 * Real.sqrt x ≤ x := by
    have product := mul_le_mul_of_nonneg_right rootLarge (Real.sqrt_nonneg x)
    nlinarith [Real.sq_sqrt positive.le]
  linarith [log_budget x large, log_two_precise.2]

theorem theta_linear (n : Nat) (large : 1024 ≤ n) : (n : ℝ) / 4 ≤ Chebyshev.theta n := by
  have valueLarge : (1024 : ℝ) ≤ n := by exact_mod_cast large
  have positive : (0 : ℝ) ≤ n := by positivity
  have rootSquare := Real.sq_sqrt positive
  have logError := mul_le_mul_of_nonneg_left (log_budget n valueLarge)
    (show 0 ≤ 2 * Real.sqrt (n : ℝ) by positivity)
  have mainTerm := mul_le_mul_of_nonneg_left log_two_precise.1 positive
  nlinarith [Chebyshev.theta_ge n, log_successor_budget n valueLarge]

def cutoff (scale : Nat) : Nat := max 1024 (6 * scale.size + 12)

def auxiliaryPrimes (limit field : Nat) : Finset Nat :=
  (Finset.range (limit + 1)).filter (fun q => q.Prime ∧ q ≠ 2 ∧ q ≠ field)

def product (limit field : Nat) : Nat := ∏ q ∈ auxiliaryPrimes limit field, q

private theorem mem_auxiliary_primes (limit field q : Nat) :
    q ∈ auxiliaryPrimes limit field ↔ q ≤ limit ∧ q.Prime ∧ q ≠ 2 ∧ q ≠ field := by
  simp only [auxiliaryPrimes, Finset.mem_filter, Finset.mem_range, Nat.lt_succ_iff]

private theorem product_positive (limit field : Nat) : 0 < product limit field :=
  Finset.prod_pos (fun q member => ((mem_auxiliary_primes limit field q).mp member).2.1.pos)

private theorem primorial_comparison (limit field : Nat) (large : 3 ≤ field) :
    primorial limit ≤ 2 * field * product limit field := by
  let original := (Finset.range (limit + 1)).filter Nat.Prime
  let restored := insert 2 (insert field (auxiliaryPrimes limit field))
  have included : original ⊆ restored := by
    intro q member
    obtain ⟨range, prime⟩ := Finset.mem_filter.mp member
    have bounded : q ≤ limit := by simpa using Finset.mem_range.mp range
    by_cases two : q = 2
    · simp [restored, two]
    by_cases characteristic : q = field
    · simp [restored, characteristic]
    exact Finset.mem_insert_of_mem (Finset.mem_insert_of_mem
      ((mem_auxiliary_primes limit field q).mpr ⟨bounded, prime, two, characteristic⟩))
  have extrasPositive : ∀ q ∈ restored, q ∉ original → 1 ≤ q := by
    intro q present _
    rcases Finset.mem_insert.mp present with rfl | present
    · decide
    rcases Finset.mem_insert.mp present with rfl | present
    · omega
    exact Nat.succ_le_of_lt ((mem_auxiliary_primes limit field q).mp present).2.1.pos
  have compared := Finset.prod_le_prod_of_subset_of_one_le included extrasPositive
  have twoNot : 2 ∉ insert field (auxiliaryPrimes limit field) := by
    simp [mem_auxiliary_primes, show 2 ≠ field by omega]
  have fieldNot : field ∉ auxiliaryPrimes limit field := by
    simp [mem_auxiliary_primes]
  change primorial limit ≤ ∏ q ∈ insert 2 (insert field (auxiliaryPrimes limit field)), q at compared
  rw [Finset.prod_insert twoNot, Finset.prod_insert fieldNot, ← Nat.mul_assoc] at compared
  exact compared

private theorem log_scale (scale : Nat) (positive : 0 < scale) :
    Real.log (scale : ℝ) ≤ (7 / 10 : ℝ) * scale.size := by
  have castPositive : (0 : ℝ) < scale := by exact_mod_cast positive
  have below : (scale : ℝ) < (2 : ℝ) ^ scale.size := by exact_mod_cast Nat.lt_size_self scale
  have compared := Real.log_lt_log castPositive below
  rw [Real.log_pow] at compared
  have timesWidth := mul_le_mul_of_nonneg_left log_two_precise.2
    (show (0 : ℝ) ≤ scale.size by positivity)
  linarith

theorem product_wide (scale field : Nat) (large : 3 ≤ field) (within : field ≤ scale) :
    8 * scale < product (cutoff scale) field := by
  have linear := theta_linear (cutoff scale) (Nat.le_max_left _ _)
  have cap : (6 : ℝ) * scale.size + 12 ≤ cutoff scale := by
    exact_mod_cast (Nat.le_max_right 1024 (6 * scale.size + 12))
  have fieldPositive : 0 < field := by omega
  have scalePositive : 0 < scale := by omega
  have fieldLog : Real.log (field : ℝ) ≤ (7 / 10 : ℝ) * scale.size :=
    (log_scale field fieldPositive).trans (mul_le_mul_of_nonneg_left
      (by exact_mod_cast Nat.size_le_size within) (by norm_num))
  have logEight : Real.log (8 : ℝ) = 3 * Real.log 2 := by
    rw [show (8 : ℝ) = 2 ^ 3 by norm_num, Real.log_pow]
    norm_num
  have logEightScale : Real.log (8 * (scale : ℝ)) ≤ (7 / 10 : ℝ) * (scale.size + 3) := by
    rw [Real.log_mul (by norm_num) (by positivity : (scale : ℝ) ≠ 0), logEight]
    linarith [log_scale scale scalePositive, log_two_precise.2]
  by_contra narrow
  have productBound : (product (cutoff scale) field : ℝ) ≤ 8 * (scale : ℝ) := by
    exact_mod_cast (Nat.le_of_not_gt narrow)
  have productPositive : (0 : ℝ) < product (cutoff scale) field := by
    exact_mod_cast product_positive (cutoff scale) field
  have productLog := (Real.log_le_log productPositive productBound).trans logEightScale
  have primorialBound : (primorial (cutoff scale) : ℝ) ≤
      2 * (field : ℝ) * (product (cutoff scale) field : ℝ) := by
    exact_mod_cast primorial_comparison (cutoff scale) field large
  have fieldPositiveReal : (0 : ℝ) < field := by exact_mod_cast fieldPositive
  have compared := Real.log_le_log
    (show (0 : ℝ) < primorial (cutoff scale) by exact_mod_cast primorial_pos (cutoff scale)) primorialBound
  rw [Real.log_mul (by positivity) productPositive.ne',
    Real.log_mul (by norm_num : (2 : ℝ) ≠ 0) fieldPositiveReal.ne'] at compared
  have theta : Chebyshev.theta (cutoff scale) = Real.log (primorial (cutoff scale) : ℝ) := by
    simpa only [Nat.floor_natCast] using Chebyshev.theta_eq_log_primorial (cutoff scale : ℝ)
  rw [← theta] at compared
  have widthNonnegative : (0 : ℝ) ≤ scale.size := by positivity
  linarith [log_two_precise.2]

theorem stopping_targets (field : Nat) (large : 3 ≤ field) :
    2 * (2 * field.sqrt + 2) < product (cutoff field) field ∧
      2 * field < product (cutoff field) field := by
  have wide := product_wide field field large le_rfl
  have root := Nat.sqrt_le_self field
  omega

theorem generic_stopping_target (field target : Nat) (large : 3 ≤ field) :
    2 * target < product (cutoff (max field (target + 1))) field := by
  have wide := product_wide (max field (target + 1)) field large (Nat.le_max_left _ _)
  have room := Nat.le_max_right field (target + 1)
  omega

private theorem prefix_candidate (scale field target next : Nat) (used : Finset Nat)
    (large : 3 ≤ field) (within : field ≤ scale) (room : 2 * target ≤ 8 * scale)
    (covers : ∀ q ∈ auxiliaryPrimes (cutoff scale) field, q < next → q ∈ used)
    (positive : ∀ q ∈ used, 1 ≤ q) (unfinished : ∏ q ∈ used, q ≤ 2 * target) :
    next ≤ cutoff scale := by
  by_contra beyond
  have subset : auxiliaryPrimes (cutoff scale) field ⊆ used := by
    intro q member
    have bound := ((mem_auxiliary_primes (cutoff scale) field q).mp member).1
    exact covers q member (by omega)
  have compared : product (cutoff scale) field ≤ ∏ q ∈ used, q :=
    Finset.prod_le_prod_of_subset_of_one_le subset (fun q member _ => positive q member)
  exact (not_lt_of_ge (compared.trans (unfinished.trans room))) (product_wide scale field large within)

theorem odd_selector_next (scale field target previous next : Nat)
    (large : 3 ≤ field) (within : field ≤ scale) (room : 2 * target ≤ 8 * scale)
    (least : ∀ q, previous < q → q < next → q ≠ field → ¬ q.Prime)
    (unfinished : product previous field ≤ 2 * target) :
    next ≤ cutoff scale := by
  apply prefix_candidate scale field target next (auxiliaryPrimes previous field)
    large within room ?_ ?_ unfinished
  · intro q member before
    obtain ⟨_, prime, odd, different⟩ := (mem_auxiliary_primes (cutoff scale) field q).mp member
    have earlier : q ≤ previous := by
      by_contra later
      exact least q (by omega) before different prime
    exact (mem_auxiliary_primes previous field q).mpr ⟨earlier, prime, odd, different⟩
  · intro q member
    exact Nat.succ_le_of_lt ((mem_auxiliary_primes previous field q).mp member).2.1.pos

theorem classical_selector_candidate (scale field target current modulus : Nat)
    (large : 3 ≤ field) (within : field ≤ scale) (room : 2 * target ≤ 8 * scale)
    (provenance : modulus = ∏ q ∈ (Finset.range current).filter (fun q => q.Prime ∧ q ≠ field), q)
    (unfinished : modulus ≤ 2 * target) :
    current ≤ cutoff scale := by
  rw [provenance] at unfinished
  apply prefix_candidate scale field target current _ large within room ?_ ?_ unfinished
  · intro q member before
    obtain ⟨_, prime, _, different⟩ := (mem_auxiliary_primes (cutoff scale) field q).mp member
    exact Finset.mem_filter.mpr ⟨Finset.mem_range.mpr before, prime, different⟩
  · intro q member
    exact Nat.succ_le_of_lt (Finset.mem_filter.mp member).2.1.pos

theorem cutoff_strictly_smaller (scale : Nat) : cutoff scale < 65536 + 16 * scale.size := by
  unfold cutoff
  exact max_lt_iff.mpr ⟨by omega, by omega⟩

theorem int32_search_domain (field : Nat) (bits : field.size ≤ 33550335) :
    4 * cutoff field ≤ 2147483647 := by
  have cap := cutoff_strictly_smaller field
  omega

end Cryptopals.SchoofCompactPrimeBound
