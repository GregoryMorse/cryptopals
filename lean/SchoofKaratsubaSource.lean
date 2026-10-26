import SchoofKaratsubaShape
import SchoofSignedArrayWrites

set_option autoImplicit false

/-! Literal low-first fixed-array Karatsuba arithmetic. Child results and
all retained zero cells have their source lengths. Every write boundary
is derived from the computed split; no successful-trace input is used. -/
namespace Cryptopals.SchoofKaratsubaSource

open SchoofTorsionRing SchoofIntBridge SchoofKaratsuba
open SchoofKaratsubaShape SchoofSignedArrayWrites SchoofSchoolbookBounds Polynomial

def middle (low sum high : List Int) : List Int :=
  writeRow (writeRow sum low 0 (-1)) high 0 (-1)

def combine (width offset : Nat) (low sum high : List Int) : List Int :=
  writeRow (writeRow (writeRow (List.replicate width 0) low 0 1)
    (middle low sum high) offset 1) high (2 * offset) 1

theorem middle_length (low sum high : List Int) : (middle low sum high).length = sum.length := by
  simp only [middle, write_length]

theorem combine_length (width offset : Nat) (low sum high : List Int) :
    (combine width offset low sum high).length = width := by
  simp only [combine, write_length, List.length_replicate]

def Fits (width offset : Nat) (low sum high : List Int) : Prop :=
  low.length ≤ sum.length ∧ high.length ≤ sum.length ∧
    low.length ≤ width ∧ offset + sum.length ≤ width ∧ 2 * offset + high.length ≤ width

theorem middle_polynomial (low sum high : List Int)
    (lowFits : low.length ≤ sum.length) (highFits : high.length ≤ sum.length) :
    fromCoefficients (middle low sum high) = fromCoefficients sum - fromCoefficients low - fromCoefficients high := by
  have first := write_polynomial sum low 0 (-1) (by omega)
  have second := write_polynomial (writeRow sum low 0 (-1)) high 0 (-1) (by rw [write_length]; omega)
  dsimp only [middle]
  rw [second, first]
  simp only [map_neg, map_one, pow_zero, _root_.mul_one, neg_mul, _root_.one_mul]
  ring

theorem combine_polynomial (width offset : Nat) (low sum high : List Int)
    (fits : Fits width offset low sum high) :
    fromCoefficients (combine width offset low sum high) =
      fromCoefficients low + X ^ offset * (fromCoefficients sum - fromCoefficients low - fromCoefficients high) +
        X ^ (2 * offset) * fromCoefficients high := by
  obtain ⟨lowMiddle, highMiddle, lowFits, middleFits, highFits⟩ := fits
  have first := write_polynomial (List.replicate width 0) low 0 1 (by simp only [List.length_replicate]; omega)
  have second := write_polynomial (writeRow (List.replicate width 0) low 0 1) (middle low sum high) offset 1
    (by rw [write_length, List.length_replicate, middle_length]; exact middleFits)
  have third := write_polynomial (writeRow (writeRow (List.replicate width 0) low 0 1) (middle low sum high) offset 1)
    high (2 * offset) 1 (by rw [write_length, write_length, List.length_replicate]; exact highFits)
  dsimp only [combine]
  rw [third, second, first, middle_polynomial low sum high lowMiddle highMiddle]
  simp only [fromCoefficients_zeros, map_one, pow_zero, _root_.mul_one, _root_.one_mul, zero_add]

theorem integer_rows_polynomial (values left right : List Int) (offset : Nat)
    (fits : offset + left.length + right.length ≤ values.length + 1) :
    fromCoefficients (accumulateIntegerRows values left right offset fits) =
      fromCoefficients values + X ^ offset * fromCoefficients left * fromCoefficients right := by
  induction left generalizing values offset with
  | nil => simp only [accumulateIntegerRows, fromCoefficients_empty, mul_zero, zero_mul, add_zero]
  | cons coefficient rest ih =>
      have rowFits : offset + right.length ≤ values.length := by simp only [List.length_cons] at fits; omega
      let updated := accumulateIntegerRow values right offset coefficient rowFits
      have remaining : offset + 1 + rest.length + right.length ≤ updated.length + 1 := by
        rw [accumulateIntegerRow_length]
        simp only [List.length_cons] at fits
        omega
      change fromCoefficients (accumulateIntegerRows updated rest right (offset + 1) remaining) = _
      rw [ih updated (offset + 1) remaining, integer_row_polynomial values right offset coefficient rowFits,
        fromCoefficients_cons, pow_succ]
      ring

theorem convolution_polynomial (left right : List Int) :
    fromCoefficients (convolution left right) = fromCoefficients left * fromCoefficients right := by
  cases left with
  | nil => simp only [convolution, fromCoefficients_empty, zero_mul]
  | cons first rest =>
      cases right with
      | nil => simp only [convolution, fromCoefficients_empty, mul_zero]
      | cons second others =>
          dsimp only [convolution]
          rw [integer_rows_polynomial]
          simp only [fromCoefficients_zeros, pow_zero, _root_.one_mul, zero_add]

def run (left right : List Int) : List Int :=
  if left = [] ∨ right = [] then []
  else if min left.length right.length < 64 ∨ max left.length right.length > 2 * min left.length right.length then
    convolution left right
  else
    let offset := max left.length right.length / 2
    let leftLow := left.take offset
    let leftHigh := left.drop offset
    let rightLow := right.take offset
    let rightHigh := right.drop offset
    let low := run leftLow rightLow
    let high := run leftHigh rightHigh
    let sum := run (addCoefficientLists leftLow leftHigh) (addCoefficientLists rightLow rightHigh)
    combine (span left.length right.length) offset low sum high
termination_by max left.length right.length
decreasing_by
  all_goals
    simp_wf
    try simp only [length_addCoefficientLists, List.length_take, List.length_drop]
    omega

theorem run_length (left right : List Int) : (run left right).length = span left.length right.length := by
  rw [run]
  split_ifs with empty small
  · rcases empty with zero | zero <;> subst_vars <;> simp only [List.length_nil, span_zero_left, span_zero_right]
  · rw [convolution_length]
    simp only [span, List.length_eq_zero_iff, empty, ↓reduceIte]
  · exact combine_length _ _ _ _ _

theorem node_fits (left right : List Int) (balanced : Balanced left.length right.length) :
    Fits (span left.length right.length) (split left.length right.length)
      (run (left.take (split left.length right.length)) (right.take (split left.length right.length)))
      (run (addCoefficientLists (left.take (split left.length right.length)) (left.drop (split left.length right.length)))
        (addCoefficientLists (right.take (split left.length right.length)) (right.drop (split left.length right.length))))
      (run (left.drop (split left.length right.length)) (right.drop (split left.length right.length))) := by
  have sizes := split_bounds left.length right.length balanced
  have subtraction := subtraction_fits left.length right.length balanced
  have assembly := assembly_fits left.length right.length balanced
  simp only [Fits, run_length, length_addCoefficientLists, List.length_take, List.length_drop]
  rw [Nat.min_eq_left sizes.2.1, Nat.min_eq_left sizes.2.2.1]
  exact ⟨subtraction.1,subtraction.2,assembly.1,assembly.2.1,assembly.2.2⟩

theorem run_polynomial (left right : List Int) :
    fromCoefficients (run left right) = fromCoefficients left * fromCoefficients right := by
  fun_induction run left right with
  | case1 left right empty =>
      rcases empty with zero | zero <;> subst_vars <;> simp only [fromCoefficients_empty, zero_mul, mul_zero]
  | case2 left right empty small => exact convolution_polynomial left right
  | case3 left right empty small offset leftLow leftHigh rightLow rightHigh low high sum ihLow ihHigh ihSum =>
      have fits : Fits (span left.length right.length) offset low sum high := node_fits left right small
      rw [combine_polynomial _ _ _ _ _ fits]
      dsimp only [low, high, sum]
      rw [ihLow, ihHigh, ihSum, fromCoefficients_addCoefficientLists, fromCoefficients_addCoefficientLists]
      have bounds := split_bounds left.length right.length small
      have lowLeft : leftLow.length = offset := by simp only [leftLow, List.length_take]; exact Nat.min_eq_left bounds.2.1
      have lowRight : rightLow.length = offset := by simp only [rightLow, List.length_take]; exact Nat.min_eq_left bounds.2.2.1
      have leftSplit : leftLow ++ leftHigh = left := List.take_append_drop offset left
      have rightSplit : rightLow ++ rightHigh = right := List.take_append_drop offset right
      rw [← leftSplit, ← rightSplit]
      exact (split_arrays_recombine leftLow leftHigh rightLow rightHigh offset lowLeft lowRight).symm

theorem cast_run_polynomial (p : Nat) (left right : List Int) :
    fromCoefficients (castCoefficients p (run left right)) =
      fromCoefficients (castCoefficients p left) * fromCoefficients (castCoefficients p right) := by
  let hom : Int →+* ZMod p := Int.castRingHom (ZMod p)
  have mapped := congrArg (Polynomial.map hom) (run_polynomial left right)
  simp only [Polynomial.map_mul, map_fromCoefficients] at mapped
  have castEq (values : List Int) : castCoefficients p values = values.map hom := by
    induction values with
    | nil => rfl
    | cons head tail ih => simp only [castCoefficients, List.map_cons, ih, hom, Int.coe_castRingHom]
  rw [castEq, castEq, castEq]
  exact mapped

theorem normalized_source_reference (p : Nat) [Fact (Nat.Prime p)] (left right : List Int) :
    normalizeFieldArray p (run left right) = multiplyIntegerLoops p left right := by
  have same := (cast_run_polynomial p left right).trans (multiplyIntegerLoops_correct p left right).symm
  have arrays := normalizeFieldArray_eq_of_polynomial_eq p (run left right) (multiplyIntegerLoops p left right) same
  simpa only [normalizeFieldArray_multiplyIntegerLoops] using arrays

end Cryptopals.SchoofKaratsubaSource
