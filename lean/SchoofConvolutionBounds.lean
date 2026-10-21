import SchoofNewtonSourceGuard

/-! Stored convolution spans, including all-zero and trailing-zero inputs.
Polynomial degree alone cannot justify Python's direct product indexing.
The unnormalized Karatsuba buffers retain the required coefficient span. -/
namespace Cryptopals.SchoofConvolutionBounds

open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofKaratsuba
open Cryptopals.SchoofNewtonListBridge
open Cryptopals.SchoofNewtonSourceGuard

variable {R : Type*} [CommRing R]

theorem schoolbook_length (left right : List R) (leftNonempty : left ≠ []) (rightNonempty : right ≠ []) :
    (multiplyCoefficientLists left right).length = left.length + right.length - 1 := by
  induction left with
  | nil => contradiction
  | cons head tail ih =>
    cases tail with
    | nil =>
      have rightPositive := List.length_pos_of_ne_nil rightNonempty
      simp only [multiplyCoefficientLists, length_addCoefficientLists, List.length_map,
        List.length_cons, List.length_nil]
      omega
    | cons next rest =>
      have tailLength := ih (by simp)
      simp only [multiplyCoefficientLists, length_addCoefficientLists, List.length_map,
        List.length_cons] at tailLength ⊢
      have rightPositive := List.length_pos_of_ne_nil rightNonempty
      omega

theorem combine_length_bounds (split : Nat) (low sum high : List R) :
    split + sum.length ≤ (combineProducts split low sum high).length ∧
      2 * split + high.length ≤ (combineProducts split low sum high).length := by
  simp only [combineProducts, subtractCoefficients, length_addCoefficientLists,
    List.length_map, List.length_append, List.length_replicate]
  omega

theorem karatsuba_length_lower (left right : List R) : left ≠ [] → right ≠ [] →
    left.length + right.length - 1 ≤ (karatsuba left right).length := by
  fun_induction karatsuba left right with
  | case1 left right empty =>
    intro leftNonempty rightNonempty
    rcases empty with empty | empty
    · exact False.elim (leftNonempty empty)
    · exact False.elim (rightNonempty empty)
  | case2 left right _ _ =>
    intro leftNonempty rightNonempty
    exact (schoolbook_length left right leftNonempty rightNonempty).symm.le
  | case3 left right _ small split leftLow leftHigh rightLow rightHigh low high sum _ ihHigh ihSum =>
    intro _ _
    have splitLeMin : split ≤ min left.length right.length := by dsimp [split]; omega
    have splitPositive : 0 < split := by dsimp [split]; omega
    have leftLowLength : leftLow.length = split := by
      simp only [leftLow, List.length_take, Nat.min_eq_left (splitLeMin.trans (Nat.min_le_left _ _))]
    have rightLowLength : rightLow.length = split := by
      simp only [rightLow, List.length_take, Nat.min_eq_left (splitLeMin.trans (Nat.min_le_right _ _))]
    have leftHighLength : leftHigh.length = left.length - split := by simp only [leftHigh, List.length_drop]
    have rightHighLength : rightHigh.length = right.length - split := by simp only [rightHigh, List.length_drop]
    have sumLeftNonempty : addCoefficientLists leftLow leftHigh ≠ [] := by
      intro empty
      have lengths := congrArg List.length empty
      rw [length_addCoefficientLists, leftLowLength, List.length_nil] at lengths
      omega
    have sumRightNonempty : addCoefficientLists rightLow rightHigh ≠ [] := by
      intro empty
      have lengths := congrArg List.length empty
      rw [length_addCoefficientLists, rightLowLength, List.length_nil] at lengths
      omega
    have sumBound := ihSum sumLeftNonempty sumRightNonempty
    change (addCoefficientLists leftLow leftHigh).length +
      (addCoefficientLists rightLow rightHigh).length - 1 ≤ sum.length at sumBound
    rw [length_addCoefficientLists, length_addCoefficientLists, leftLowLength, rightLowLength] at sumBound
    have bounds := combine_length_bounds split low sum high
    by_cases leftEmpty : leftHigh = []
    · rw [leftEmpty, List.length_nil] at leftHighLength sumBound
      omega
    · by_cases rightEmpty : rightHigh = []
      · rw [rightEmpty, List.length_nil] at rightHighLength sumBound
        omega
      · have highBound := ihHigh leftEmpty rightEmpty
        change leftHigh.length + rightHigh.length - 1 ≤ high.length at highBound
        have leftPositive := List.length_pos_of_ne_nil leftEmpty
        have rightPositive := List.length_pos_of_ne_nil rightEmpty
        omega

theorem sourceQuotient_length (p : Nat) (initial values cache : List Int) :
    (sourceQuotient p initial values cache).length = values.length - initial.length := by
  simp only [sourceQuotient, List.length_reverse, paddedTake_length]

theorem sourceProduct_covers_source (p : Nat) (initial values cache : List Int)
    (long : initial.length < values.length) :
    values.length ≤ (sourceProduct p initial values cache).length := by
  have quotientLength := sourceQuotient_length p initial values cache
  have quotientNonempty : sourceQuotient p initial values cache ≠ [] := by
    intro empty
    rw [empty, List.length_nil] at quotientLength
    omega
  have bound := karatsuba_length_lower (sourceQuotient p initial values cache) (initial ++ [1])
    quotientNonempty (by simp)
  change (sourceQuotient p initial values cache).length + (initial ++ [1]).length - 1 ≤
    (sourceProduct p initial values cache).length at bound
  rw [quotientLength, List.length_append, List.length_singleton] at bound
  omega

theorem sourceProduct_index_safe (p : Nat) (initial values cache : List Int)
    (long : initial.length < values.length) (index : Nat) (inside : index < values.length) :
    index < (sourceProduct p initial values cache).length :=
  inside.trans_le (sourceProduct_covers_source p initial values cache long)

end Cryptopals.SchoofConvolutionBounds
