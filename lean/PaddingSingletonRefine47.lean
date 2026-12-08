import PaddingLinearSelectorFamily47
import Mathlib.Tactic.Linarith

set_option autoImplicit false

namespace Cryptopals.PaddingSingletonRefine47

open PaddingIntervals PaddingOracleHostRefine PaddingOracleHostMerge

/-- Refining an already known point by an accepted positive multiplier
    preserves exactly that one-point list, including its quotient window. -/
theorem refine_one_singleton (message multiplier modulus b : Int)
    (positiveMessage : 0 ≤ message) (positiveMultiplier : 0 < multiplier)
    (positiveB : 0 < b) (wide : 3 * b ≤ modulus)
    (accepted : PrefixAccepted (message * multiplier) modulus b) :
    refineOne (message, message) multiplier modulus b = [(message, message)] := by
  let quotient := (message * multiplier) / modulus
  let residue := (message * multiplier) % modulus
  have positiveModulus : 0 < modulus := by omega
  have residueBounds : 2 * b ≤ residue ∧ residue < 3 * b := accepted
  have decomposition : quotient * modulus + residue = message * multiplier := by
    dsimp [quotient, residue]
    have equality := Int.mul_ediv_add_emod (message * multiplier) modulus
    rw [Int.mul_comm modulus] at equality
    exact equality
  have quotientNonnegative : 0 ≤ quotient := by
    dsimp [quotient]
    exact Int.ediv_nonneg (Int.mul_nonneg positiveMessage (by omega)) (by omega)
  have firstLe :
      ceilDiv (message * multiplier - (3 * b - 1)) modulus ≤ quotient :=
    (ceiling_division _ _ _ positiveModulus).mpr (by nlinarith)
  have firstGe :
      quotient ≤ ceilDiv (message * multiplier - (3 * b - 1)) modulus := by
    by_contra contrary
    have prior : ceilDiv (message * multiplier - (3 * b - 1)) modulus ≤
        quotient - 1 := by omega
    have priorBound := (ceiling_division _ _ _ positiveModulus).mp prior
    nlinarith
  have firstExact :
      max 0 (ceilDiv (message * multiplier - (3 * b - 1)) modulus) = quotient := by
    omega
  have lastExact :
      (message * multiplier - 2 * b) / modulus = quotient := by
    rw [Int.ediv_eq_iff_of_pos positiveModulus]
    constructor <;> nlinarith
  have witness := euclidean_quotient_witness message multiplier modulus b accepted
  have retained : Contains (refineRange (message, message) multiplier quotient modulus b)
      message := refinement_preserves _ _ _ _ _ _ positiveMultiplier
        (by simp [Contains]) witness
  have point : refineRange (message, message) multiplier quotient modulus b =
      (message, message) := by
    dsimp [Contains, refineRange] at retained ⊢
    apply Prod.ext <;> omega
  simp [refineOne, firstExact, lastExact, intRange, retainProposal, point]

/-- On the separated pair, the actual sort-and-merge refinement keeps the
    exact two-singleton representation after every displayed shared hit. -/
theorem refine_separated_pair (b j : Int)
    (positiveB : 0 < b) (nonnegativeJ : 0 ≤ j)
    (beforeEdge : 3 + 384 * j < b) :
    refine [(2 * b + 1, 2 * b + 1), (2 * b + 3, 2 * b + 3)]
      (1 + 128 * j) (256 * b) b =
        [(2 * b + 1, 2 * b + 1), (2 * b + 3, 2 * b + 3)] := by
  have accepted := PaddingLinearPlateauFamily47.separated_candidates_share_hits
    b j positiveB nonnegativeJ beforeEdge
  have first := refine_one_singleton (2 * b + 1) (1 + 128 * j)
    (256 * b) b (by omega) (by omega) positiveB (by omega) accepted.1
  have second := refine_one_singleton (2 * b + 3) (1 + 128 * j)
    (256 * b) b (by omega) (by omega) positiveB (by omega) accepted.2
  simp [refine, rawRefine, first, second, sortIntervals, insertInterval,
    lexBefore, mergeSorted, mergeStep]
  omega

end Cryptopals.PaddingSingletonRefine47
