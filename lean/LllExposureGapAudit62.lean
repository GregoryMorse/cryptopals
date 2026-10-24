import LllPrimitiveExposure62

set_option autoImplicit false

/-! Audit a stronger all-vector isolation premise: counting 2*v among
competitors makes it impossible once the squared approximation factor
reaches four. The primary DirectionGap condition avoids this pitfall. -/
namespace Cryptopals.LllExposureGapAudit62

open LllReductionState62 LllGramSchmidtUpdates62 LllVectorQuality62 LllQualityNorms62
open IntegerLatticeRowOperations

theorem integer_scale_norm {n : Nat} (vector : Fin n → Int) (multiple : Int) :
    norm (rationalize (multiple • vector)) = (multiple : Rat) * (multiple : Rat) * norm (rationalize vector) := by
  have scaled : rationalize (multiple • vector) = (multiple : Rat) • rationalize vector := by
    funext column
    simp only [rationalize, Pi.smul_apply, smul_eq_mul, Int.cast_mul]
  rw [scaled]
  simp only [norm, smul_dotProduct, dotProduct_smul, smul_eq_mul]
  ring

theorem double_distinct {n : Nat} (vector : Fin n → Int) (nonzero : vector ≠ 0) :
    (2 : Int) • vector ≠ 0 ∧ (2 : Int) • vector ≠ vector ∧ (2 : Int) • vector ≠ -vector := by
  have alive : ∃ column, vector column ≠ 0 := by
    by_contra absent
    apply nonzero
    funext column
    by_contra different
    exact absent ⟨column, different⟩
  obtain ⟨column, alive⟩ := alive
  constructor
  · intro same
    have coordinate := congrFun same column
    simp only [Pi.smul_apply, smul_eq_mul, Pi.zero_apply] at coordinate
    omega
  · constructor
    · intro same
      have coordinate := congrFun same column
      simp only [Pi.smul_apply, smul_eq_mul] at coordinate
      omega
    · intro same
      have coordinate := congrFun same column
      simp only [Pi.smul_apply, smul_eq_mul, Pi.neg_apply] at coordinate
      omega

theorem all_vector_gap_impossible {m n : Nat} (basis : Fin m → Fin n → Int) (vector : Fin n → Int)
    (member : vector ∈ lattice basis) (nonzero : vector ≠ 0) (large : (4 : Rat) ≤ alpha ^ (m - 1)) :
    ¬ExposureGap basis vector := by
  intro gap
  have distinct := double_distinct vector nonzero
  have separated := gap ((2 : Int) • vector) ((lattice basis).smul_mem (2 : Int) member) distinct.1 distinct.2.1 distinct.2.2
  have doubled : norm (rationalize ((2 : Int) • vector)) = 4 * norm (rationalize vector) := by
    simpa only [Int.cast_ofNat, show (2 : Rat) * 2 = 4 by norm_num] using integer_scale_norm vector 2
  rw [doubled] at separated
  have bounded := mul_le_mul_of_nonneg_right large (norm_nonnegative (rationalize vector))
  exact (not_lt_of_ge bounded) separated

theorem dimension_six_factor (dimension : Nat) (large : 6 ≤ dimension) : (4 : Rat) ≤ alpha ^ (dimension - 1) := by
  have fifth : (4 : Rat) ≤ alpha ^ 5 := by norm_num [alpha]
  exact le_trans fifth (pow_le_pow_right₀ (le_of_lt constants.2.2.1) (by omega))

theorem all_vector_gap_impossible_from_six {m n : Nat} (basis : Fin m → Fin n → Int) (vector : Fin n → Int)
    (member : vector ∈ lattice basis) (nonzero : vector ≠ 0) (large : 6 ≤ m) : ¬ExposureGap basis vector :=
  all_vector_gap_impossible basis vector member nonzero (dimension_six_factor m large)

end Cryptopals.LllExposureGapAudit62
