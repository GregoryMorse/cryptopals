import SchoofSchoolbookBounds

set_option autoImplicit false

/-! The native fixed-array signed writes, including every intermediate
prefix. Total list lookup is only a model totalization: callers prove
all their native write bounds before using the correspondence theorem. -/
namespace Cryptopals.SchoofSignedArrayWrites

open IntegerCoefficientMass SchoofIntBridge SchoofSchoolbookBounds SchoofTorsionRing Polynomial

def writeRow (values : List Int) : List Int → Nat → Int → List Int
  | [], _, _ => values
  | coefficient :: rest, offset, multiple =>
      writeRow (values.set offset (values[offset]?.getD 0 + multiple * coefficient)) rest (offset + 1) multiple

theorem write_length (values part : List Int) (offset : Nat) (multiple : Int) :
    (writeRow values part offset multiple).length = values.length := by
  induction part generalizing values offset with
  | nil => rfl
  | cons coefficient rest ih => simp only [writeRow, ih, List.length_set]

theorem write_empty (values : List Int) (offset : Nat) (multiple : Int) : writeRow values [] offset multiple = values := rfl

theorem write_fitted (values part : List Int) (offset : Nat) (multiple : Int)
    (fits : offset + part.length ≤ values.length) :
    writeRow values part offset multiple = accumulateIntegerRow values part offset multiple fits := by
  induction part generalizing values offset with
  | nil => rfl
  | cons coefficient rest ih =>
      have within : offset < values.length := by simp only [List.length_cons] at fits; omega
      let updated := addIntegerCoefficient values offset (multiple * coefficient) within
      have remaining : offset + 1 + rest.length ≤ updated.length := by
        simp only [updated, addIntegerCoefficient, List.length_set]
        simp only [List.length_cons] at fits
        omega
      change writeRow _ rest (offset + 1) multiple = accumulateIntegerRow updated rest (offset + 1) multiple remaining
      have same : values.set offset (values[offset]?.getD 0 + multiple * coefficient) = updated := by
        simp only [List.getElem?_eq_getElem within, Option.getD_some, updated, addIntegerCoefficient, List.get_eq_getElem]
      rw [same]
      exact ih updated (offset + 1) remaining

theorem write_mass (values part : List Int) (offset : Nat) (multiple : Int)
    (fits : offset + part.length ≤ values.length) :
    mass (writeRow values part offset multiple) ≤ mass values + multiple.natAbs * mass part := by
  rw [write_fitted values part offset multiple fits]
  exact row_mass values part offset multiple fits

theorem write_prefix_mass (values part : List Int) (offset count : Nat) (multiple : Int)
    (fits : offset + part.length ≤ values.length) :
    mass (writeRow values (part.take count) offset multiple) ≤ mass values + multiple.natAbs * mass part := by
  rw [write_fitted values (part.take count) offset multiple (by simp only [List.length_take]; omega)]
  exact row_prefix_mass values part offset count multiple fits

theorem write_add_mass (values part : List Int) (offset : Nat)
    (fits : offset + part.length ≤ values.length) :
    mass (writeRow values part offset 1) ≤ mass values + mass part := by
  simpa only [Int.natAbs_one, Nat.one_mul] using write_mass values part offset 1 fits

theorem write_subtract_mass (values part : List Int) (offset : Nat)
    (fits : offset + part.length ≤ values.length) :
    mass (writeRow values part offset (-1)) ≤ mass values + mass part := by
  simpa only [Int.natAbs_neg, Int.natAbs_one, Nat.one_mul] using write_mass values part offset (-1) fits

theorem integer_row_polynomial (values part : List Int) (offset : Nat) (multiple : Int)
    (fits : offset + part.length ≤ values.length) :
    fromCoefficients (accumulateIntegerRow values part offset multiple fits) =
      fromCoefficients values + C multiple * X ^ offset * fromCoefficients part := by
  induction part generalizing values offset with
  | nil => simp only [accumulateIntegerRow, fromCoefficients_empty, mul_zero, add_zero]
  | cons coefficient rest ih =>
      have within : offset < values.length := by simp only [List.length_cons] at fits; omega
      let updated := addIntegerCoefficient values offset (multiple * coefficient) within
      have remaining : offset + 1 + rest.length ≤ updated.length := by
        simp only [updated, addIntegerCoefficient, List.length_set]
        simp only [List.length_cons] at fits
        omega
      change fromCoefficients (accumulateIntegerRow updated rest (offset + 1) multiple remaining) = _
      rw [ih updated (offset + 1) remaining]
      have step : fromCoefficients updated = fromCoefficients values + C (multiple * coefficient) * X ^ offset :=
        fromCoefficients_addCoefficient values offset (multiple * coefficient) within
      rw [step, fromCoefficients_cons, map_mul, pow_succ]
      ring

theorem write_polynomial (values part : List Int) (offset : Nat) (multiple : Int)
    (fits : offset + part.length ≤ values.length) :
    fromCoefficients (writeRow values part offset multiple) =
      fromCoefficients values + C multiple * X ^ offset * fromCoefficients part := by
  rw [write_fitted values part offset multiple fits]
  exact integer_row_polynomial values part offset multiple fits

end Cryptopals.SchoofSignedArrayWrites
