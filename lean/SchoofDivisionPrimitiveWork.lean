import SchoofSignedProductWork

set_option autoImplicit false

/-! Ordinary normalized polynomial primitives for recurrence preparation.
Unlike quotient-ring products these do not reduce modulo a torsion modulus.
Signed input normalization and the native negation-then-addition route are
charged explicitly. -/
namespace Cryptopals.SchoofDivisionPrimitiveWork

open SchoofIntBridge SchoofCanonicalCoefficients SchoofSignedProductWork
open SchoofPolynomialArithmeticWork

def normalizeCost (p : Nat) (values : List Int) : Nat :=
  SchoofSchoolbookWork.normalizationCost p values+
    (SchoofTrimWork.run (reduceIntegerCoefficients p values)).checks+values.length+2

def normalizeBudget (inputHeight height width : Nat) : Nat :=
  width*((inputHeight+height+1)^2+2)+2*width+4

theorem normalize_cost_bound (p inputHeight height width : Nat) (within : p < 2^height)
    (values : List Int) (bounded : Bounded inputHeight width values) :
    normalizeCost p values ≤ normalizeBudget inputHeight height width := by
  have map := SchoofDivisionWrapperWork.normalization_pointwise p height inputHeight within values bounded.2
  have checks := SchoofTrimWork.checks_bound (reduceIntegerCoefficients p values)
  rw [show (reduceIntegerCoefficients p values).length=values.length by
    simp only [reduceIntegerCoefficients,List.length_map]] at checks
  have length := bounded.1
  have enlarged := Nat.mul_le_mul_right ((inputHeight+height+1)^2+2) bounded.1
  unfold normalizeCost normalizeBudget
  omega

theorem normalized_bounded (p height width : Nat) (positive : 0 < p) (within : p < 2^height)
    (values : List Int) (length : values.length ≤ width) :
    Bounded height width (normalizeFieldArray p values) :=
  canonical_bounded p height width within _ (normalized_canonical p positive values)
    ((normalizeFieldArray_length_le p values).trans length)

theorem bounded_mono_width (height small large : Nat) (values : List Int)
    (bounded : Bounded height small values) (width : small ≤ large) : Bounded height large values :=
  ⟨bounded.1.trans width,bounded.2⟩

theorem native_product_eq (p : Nat) [Fact (Nat.Prime p)] (left right : List Int) :
    normalizeFieldArray p (SchoofKaratsubaSource.run left right) =
      multiplyIntegerLoopsSkip p left right := by
  rw [SchoofKaratsubaSource.normalized_source_reference,multiplyIntegerLoopsSkip_eq]

theorem product_length (p : Nat) (left right : List Int) :
    (multiplyIntegerLoopsSkip p left right).length ≤ left.length+right.length := by
  rw [multiplyIntegerLoopsSkip_eq]
  have actual := SchoofPolynomialArrayBounds.product_length p left right
  split at actual <;> omega

theorem scalar_product_length (p : Nat) (scalar : Int) (values : List Int) :
    (multiplyIntegerLoopsSkip p [scalar] values).length ≤ values.length := by
  rw [multiplyIntegerLoopsSkip_eq]
  have actual := SchoofPolynomialArrayBounds.product_length p [scalar] values
  simp only [List.length_singleton] at actual
  split at actual <;> omega

theorem product_canonical (p : Nat) (left right : List Int) :
    normalizeFieldArray p (multiplyIntegerLoopsSkip p left right) =
      multiplyIntegerLoopsSkip p left right := by
  rw [multiplyIntegerLoopsSkip_eq]
  exact SchoofPolynomialArrayBounds.product_canonical p left right

theorem product_bounded (p height leftWidth rightWidth : Nat) (positive : 0 < p)
    (within : p < 2^height) (left right : List Int)
    (hl : left.length ≤ leftWidth) (hr : right.length ≤ rightWidth) :
    Bounded height (leftWidth+rightWidth) (multiplyIntegerLoopsSkip p left right) := by
  have length := product_length p left right
  exact canonical_bounded p height _ within _
    (SchoofPolynomialArrayBounds.canonical_cells p positive _ (product_canonical p left right))
    (by omega)

theorem scalar_product_bounded (p height width : Nat) (positive : 0 < p)
    (within : p < 2^height) (scalar : Int) (values : List Int) (length : values.length ≤ width) :
    Bounded height width (multiplyIntegerLoopsSkip p [scalar] values) :=
  canonical_bounded p height width within _
    (SchoofPolynomialArrayBounds.canonical_cells p positive _ (product_canonical p [scalar] values))
    ((scalar_product_length p scalar values).trans length)

def multiplyCost (csharp : Bool) (p : Nat) (left right : List Int) : Nat :=
  SchoofKaratsubaBitBudget.normalizedCost (!csharp) p left right+2

def multiplyBudget (height width : Nat) : Nat :=
  multiplicationBudget height width+2

theorem multiply_cost_bound (csharp : Bool) (p height width : Nat) (within : p < 2^height)
    (left right : List Int) (hl : Bounded height width left) (hr : Bounded height width right) :
    multiplyCost csharp p left right ≤ multiplyBudget height width := by
  exact Nat.add_le_add_right (normalized_cost_bound (!csharp) p height width within left right hl hr) 2

def differenceCost (p : Nat) (left right : List Int) : Nat :=
  negCost p right+addCost p left (sourceIntegerNeg p right)+4

def differenceBudget (height width : Nat) : Nat :=
  negBudget height width+addBudget height width+4

theorem difference_bounded (p height leftWidth rightWidth : Nat) (positive : 0 < p)
    (within : p < 2^height) (left right : List Int)
    (hl : left.length ≤ leftWidth) (hr : right.length ≤ rightWidth) :
    Bounded height (max leftWidth rightWidth) (sourceIntegerDifference p left right) := by
  have length := SchoofPolynomialArrayBounds.source_difference_length p left right
  exact canonical_bounded p height _ within _
    (SchoofPolynomialArrayBounds.canonical_cells p positive _
      (SchoofPolynomialArrayBounds.source_difference_canonical p left right)) (by omega)

theorem difference_cost_bound (p height width : Nat) (positive : 0 < p) (within : p < 2^height)
    (left right : List Int) (hl : Bounded height width left) (hr : Bounded height width right)
    (leftValid : Canonical p left) (rightValid : Canonical p right) :
    differenceCost p left right ≤ differenceBudget height width := by
  have negative := neg_cost_bound p height within right rightValid
  have negLength := SchoofPolynomialArrayBounds.source_neg_length p right
  have negValid := SchoofPolynomialArrayBounds.canonical_cells p positive _
    (SchoofPolynomialArrayBounds.source_neg_canonical p right)
  have addition := add_cost_bound p height positive within left (sourceIntegerNeg p right) leftValid negValid
  have maxLength : max left.length (sourceIntegerNeg p right).length ≤ width := by
    have l := hl.1
    have r := hr.1
    omega
  have negEnlarged : negBudget height right.length ≤ negBudget height width := by
    unfold negBudget
    exact Nat.add_le_add_right (Nat.mul_le_mul_right _ hr.1) 2
  have addEnlarged : addBudget height (max left.length (sourceIntegerNeg p right).length) ≤ addBudget height width := by
    unfold addBudget
    exact Nat.add_le_add_right (Nat.mul_le_mul_right _ maxLength) 2
  unfold differenceCost differenceBudget
  omega

end Cryptopals.SchoofDivisionPrimitiveWork
