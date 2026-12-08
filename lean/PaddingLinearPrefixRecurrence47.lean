import PaddingInitialHit47

set_option autoImplicit false

namespace Cryptopals.PaddingLinearPrefixRecurrence47

open PaddingIntervals PaddingOracleHistory
open PaddingOracleHostMerge

/-- When a selected multiplier is 1 modulo 128, the anchor 2b contributes
    exactly one full 256b period per progression index. The width guard
    prevents any further wrap for the current candidate interval. -/
theorem progression_residue (b upper j multiplier message : Int)
    (_positiveB : 0 < b) (positiveMultiplier : 0 < multiplier)
    (form : multiplier = 1 + 128 * j)
    (inside : 2 * b ≤ message ∧ message ≤ 2 * b + upper)
    (narrow : upper * multiplier < 254 * b) :
    (message * multiplier) % (256 * b) =
      2 * b + (message - 2 * b) * multiplier := by
  have offsetNonnegative : 0 ≤ message - 2 * b := by omega
  have offsetBound : message - 2 * b ≤ upper := by omega
  have productNonnegative : 0 ≤ (message - 2 * b) * multiplier :=
    Int.mul_nonneg offsetNonnegative (by omega)
  have productBound := Int.mul_le_mul_of_nonneg_right offsetBound
    (by omega : 0 ≤ multiplier)
  have residueRange : 0 ≤ 2 * b + (message - 2 * b) * multiplier ∧
      2 * b + (message - 2 * b) * multiplier < 256 * b := by
    omega
  have product : message * multiplier =
      (2 * b + (message - 2 * b) * multiplier) +
        (256 * b) * j := by
    rw [form]
    ring
  rw [product, Int.add_mul_emod_self_left]
  exact Int.emod_eq_of_lt residueRange.1 residueRange.2

/-- Exact set-level recurrence for any anchored interval while the product
    stays below the next residue wrap. It uses the actual manual refinement. -/
theorem anchored_refine_membership (b upper j multiplier message : Int)
    (positiveB : 0 < b) (positiveMultiplier : 0 < multiplier)
    (form : multiplier = 1 + 128 * j)
    (inside : 2 * b ≤ message ∧ message ≤ 2 * b + upper)
    (narrow : upper * multiplier < 254 * b) :
    ContainsAny (refine [(2 * b, 2 * b + upper)] multiplier (256 * b) b)
      message ↔
    message ≤ 2 * b + (b - 1) / multiplier := by
  have old : ContainsAny [(2 * b, 2 * b + upper)] message := by
    refine ⟨(2 * b, 2 * b + upper), by simp, ?_⟩
    exact inside
  have exact := (refine_exact [(2 * b, 2 * b + upper)]
    multiplier (256 * b) b message).trans
      (candidate_after_iff _ _ _ _ _ positiveMultiplier
        (by omega) (by omega) positiveB (by omega))
  have accepted : PrefixAccepted (message * multiplier) (256 * b) b ↔
      message ≤ 2 * b + (b - 1) / multiplier := by
    unfold PrefixAccepted
    rw [progression_residue b upper j multiplier message positiveB
      positiveMultiplier form inside narrow]
    have divided : message - 2 * b ≤ (b - 1) / multiplier ↔
        (message - 2 * b) * multiplier ≤ b - 1 :=
      Int.le_ediv_iff_mul_le positiveMultiplier
    have productNonnegative : 0 ≤ (message - 2 * b) * multiplier :=
      Int.mul_nonneg (by omega) (by omega)
    constructor
    · rintro ⟨_, upperAccepted⟩
      have integerBound : (message - 2 * b) * multiplier ≤ b - 1 := by
        omega
      have quotientBound := divided.mpr integerBound
      omega
    · intro bound
      have quotientBound : message - 2 * b ≤ (b - 1) / multiplier := by
        omega
      have integerBound := divided.mp quotientBound
      constructor <;> omega
  rw [exact, accepted]
  simp only [old, true_and]

/-- In the same guarded regime, the source's quotient enumeration contains
    exactly the progression index, and its sort/merge output is one interval. -/
theorem anchored_refine_exact_list (b upper j multiplier : Int)
    (largeB : 1 < b) (nonnegativeUpper : 0 ≤ upper)
    (nonnegativeJ : 0 ≤ j)
    (positiveMultiplier : 0 < multiplier)
    (form : multiplier = 1 + 128 * j)
    (narrow : upper * multiplier < 254 * b) :
    refine [(2 * b, 2 * b + upper)] multiplier (256 * b) b =
      [(2 * b, 2 * b + min upper ((b - 1) / multiplier))] := by
  have positiveModulus : 0 < 256 * b := by omega
  have firstNumerator : (2 * b) * multiplier - (3 * b - 1) =
      (256 * b) * j - (b - 1) := by
    rw [form]
    ring
  have firstQuotient : max 0
      (ceilDiv ((2 * b) * multiplier - (3 * b - 1)) (256 * b)) = j := by
    have upperBound : ceilDiv ((2 * b) * multiplier - (3 * b - 1))
        (256 * b) ≤ j :=
      (ceiling_division _ _ j positiveModulus).mpr (by
        rw [firstNumerator]
        nlinarith)
    have lowerBound : ¬ ceilDiv ((2 * b) * multiplier - (3 * b - 1))
        (256 * b) ≤ j - 1 := by
      intro contrary
      have impossible := (ceiling_division _ _ (j - 1)
        positiveModulus).mp contrary
      rw [firstNumerator] at impossible
      nlinarith
    omega
  have lastNumerator : (2 * b + upper) * multiplier - 2 * b =
      (256 * b) * j + upper * multiplier := by
    rw [form]
    ring
  have lastQuotient :
      ((2 * b + upper) * multiplier - 2 * b) / (256 * b) = j := by
    rw [lastNumerator, Int.ediv_eq_iff_of_pos positiveModulus]
    have nonnegativeProduct : 0 ≤ upper * multiplier :=
      Int.mul_nonneg nonnegativeUpper (by omega)
    constructor <;> nlinarith
  let newUpper := 2 * b + min upper ((b - 1) / multiplier)
  have quotientUpper : (3 * b - 1 + j * (256 * b)) / multiplier =
      2 * b + (b - 1) / multiplier := by
    have numerator : 3 * b - 1 + j * (256 * b) =
        (b - 1) + (2 * b) * multiplier := by
      rw [form]
      ring
    rw [numerator, Int.add_mul_ediv_right _ _ (by omega : multiplier ≠ 0)]
    omega
  have point : refineRange (2 * b, 2 * b + upper) multiplier j
      (256 * b) b = (2 * b, newUpper) := by
    apply Prod.ext
    · dsimp [refineRange]
      have numerator : 2 * b + j * (256 * b) =
          (2 * b) * multiplier := by
        rw [form]
        ring
      have ceiling : ceilDiv (2 * b + j * (256 * b)) multiplier =
          2 * b := by
        have le : ceilDiv (2 * b + j * (256 * b)) multiplier ≤
            2 * b := (ceiling_division _ _ (2 * b) positiveMultiplier).mpr
          (by rw [numerator])
        have notLe : ¬ ceilDiv (2 * b + j * (256 * b)) multiplier ≤
            2 * b - 1 := by
          intro contrary
          have impossible := (ceiling_division _ _ (2 * b - 1)
            positiveMultiplier).mp contrary
          rw [numerator] at impossible
          nlinarith
        omega
      rw [ceiling]
      simp
    · dsimp [refineRange, newUpper]
      rw [quotientUpper]
      omega
  have retained : PaddingOracleHostRefine.retainProposal
      (2 * b, 2 * b + upper) multiplier j (256 * b) b =
        some (2 * b, newUpper) := by
    have nonnegativeQuotient : 0 ≤ (b - 1) / multiplier :=
      Int.ediv_nonneg (by omega) (by omega)
    have inside : 2 * b ≤ newUpper := by
      dsimp [newUpper]
      omega
    simp [PaddingOracleHostRefine.retainProposal, point, inside]
  have one : PaddingOracleHostRefine.refineOne
      (2 * b, 2 * b + upper) multiplier (256 * b) b =
        [(2 * b, newUpper)] := by
    have range : PaddingOracleHostRefine.intRange j j = [j] := by
      simp [PaddingOracleHostRefine.intRange]
    simp only [PaddingOracleHostRefine.refineOne, firstQuotient,
      lastQuotient, range, List.filterMap_cons, List.filterMap_nil,
      retained]
  simp [refine, PaddingOracleHostRefine.rawRefine, one,
    sortIntervals, insertInterval, mergeSorted, mergeStep, newUpper]

theorem anchored_width_strict_iff (b upper multiplier : Int)
    (positiveMultiplier : 0 < multiplier) :
    min upper ((b - 1) / multiplier) < upper ↔
      b ≤ upper * multiplier := by
  let quotient := (b - 1) / multiplier
  have divided : upper ≤ quotient ↔ upper * multiplier ≤ b - 1 :=
    Int.le_ediv_iff_mul_le positiveMultiplier
  by_cases smaller : upper ≤ quotient
  · have equal : min upper quotient = upper := min_eq_left smaller
    rw [equal]
    have product := divided.mp smaller
    omega
  · have equal : min upper quotient = quotient :=
      min_eq_right (by omega)
    rw [equal]
    have product : ¬ upper * multiplier ≤ b - 1 := by
      intro atMost
      exact smaller (divided.mpr atMost)
    omega

/-- A selected multiplier at least twice the reciprocal-width threshold
    cuts the anchored upper width by at least half. -/
theorem anchored_width_halves (b upper multiplier : Int)
    (positiveB : 0 < b) (positiveMultiplier : 0 < multiplier)
    (twiceThreshold : 2 * b ≤ upper * multiplier) :
    2 * min upper ((b - 1) / multiplier) ≤ upper := by
  let quotient := (b - 1) / multiplier
  have quotientNonnegative : 0 ≤ quotient :=
    Int.ediv_nonneg (by omega) (by omega)
  have quotientBound : quotient * multiplier ≤ b - 1 :=
    (Int.le_ediv_iff_mul_le positiveMultiplier).mp (le_refl quotient)
  have quotientSmall : 2 * quotient < upper := by
    by_contra contrary
    have nonnegativeGap : 0 ≤ (2 * quotient - upper) * multiplier :=
      Int.mul_nonneg (by omega) (by omega)
    nlinarith
  have minimum : min upper quotient = quotient :=
    min_eq_right (by omega)
  rw [minimum]
  omega

end Cryptopals.PaddingLinearPrefixRecurrence47
