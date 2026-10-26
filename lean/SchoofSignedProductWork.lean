import SchoofReductionDispatchWork

set_option autoImplicit false

/-! Source product bounds for arbitrary signed input arrays. The height is
a parameter bounding both coefficient sizes and the field modulus. This
avoids assuming a power caller pre-normalized its initial base. -/
namespace Cryptopals.SchoofSignedProductWork

open SchoofIntBridge SchoofCanonicalCoefficients SchoofNewtonCanonicalStep
open SchoofNewtonStepWork SchoofPolynomialArithmeticWork

def Bounded (height width : Nat) (values : List Int) : Prop :=
  values.length ≤ width ∧ ∀ value ∈ values, value.natAbs.size ≤ height

theorem normalized_cost_bound (skip : Bool) (p height width : Nat) (within : p<2^height)
    (left right : List Int) (hl : Bounded height width left) (hr : Bounded height width right) :
    SchoofKaratsubaBitBudget.normalizedCost skip p left right ≤ multiplicationBudget height width := by
  have native := SchoofKaratsubaBitBudget.complete_quadratic_budget skip p left right height height
    (fun value member => Nat.size_le.mp (hl.2 value member))
    (fun value member => Nat.size_le.mp (hr.2 value member))
  have widths := multiplication_bits_bound height width left right hl.1 hr.1
  have units := unit_monotone _ _ widths
  have leftLength := hl.1
  have rightLength := hr.1
  have lengths : max left.length right.length ≤ width := by omega
  have squares := Nat.pow_le_pow_left (Nat.add_le_add_right lengths 1) 2
  have core := Nat.mul_le_mul (Nat.mul_le_mul_left 64 squares) units
  have normalizationBits := Nat.pow_le_pow_left
    (show SchoofKaratsubaBitBudget.bits left right height height+p.size+1 ≤ convolutionBits height width+height+1 by
      have size := Nat.size_le.mpr within; omega) 2
  have normalization := Nat.mul_le_mul (show left.length+right.length ≤ 2*width by omega)
    (Nat.add_le_add_right normalizationBits 2)
  unfold SchoofKaratsubaBitBudget.quadraticBudget at native
  unfold multiplicationBudget
  dsimp only at native ⊢
  omega

theorem product_cost_bound (csharp : Bool) (p height width : Nat) (within : p<2^height)
    (left right : List Int) (hl : Bounded height width left) (hr : Bounded height width right) :
    productCost csharp p left right ≤ multiplicationBudget height width := by
  cases csharp
  · have enlarged : SchoofKaratsubaRecursiveWork.cost true left right ≤
        SchoofKaratsubaBitBudget.normalizedCost true p left right := Nat.le_add_right _ _
    exact enlarged.trans (normalized_cost_bound true p height width within left right hl hr)
  · exact normalized_cost_bound false p height width within left right hl hr

theorem raw_bits_bound (height width : Nat) (left right : List Int)
    (hl : Bounded height width left) (hr : Bounded height width right) :
    ∀ value ∈ SchoofKaratsubaSource.run left right, value.natAbs.size ≤ convolutionBits height width := by
  intro value member
  have actual := SchoofKaratsubaBitBudget.output_coefficient_bits left right height height
    (fun next occurs => Nat.size_le.mp (hl.2 next occurs))
    (fun next occurs => Nat.size_le.mp (hr.2 next occurs)) value member
  exact actual.trans (multiplication_bits_bound height width left right hl.1 hr.1)

theorem product_bits_bound (csharp : Bool) (p height width : Nat) (positive : 0<p) (within : p<2^height)
    (left right : List Int) (hl : Bounded height width left) (hr : Bounded height width right) :
    ∀ value ∈ product csharp p left right, value.natAbs.size ≤ convolutionBits height width := by
  cases csharp
  · exact raw_bits_bound height width left right hl hr
  · intro value member
    have canonical := normalized_canonical p positive (SchoofKaratsubaSource.run left right) value member
    have size := Nat.size_le.mpr ((cell_nat_abs p value canonical).trans within)
    exact size.trans (SchoofFastCellWork.convolution_bits_ge height width)

theorem product_length_bound (csharp : Bool) (p : Nat) (left right : List Int) :
    (product csharp p left right).length ≤ left.length+right.length := by
  have raw : (SchoofKaratsubaSource.run left right).length ≤ left.length+right.length := by
    rw [SchoofKaratsubaSource.run_length]
    exact SchoofKaratsubaShape.span_bound _ _
  cases csharp
  · exact raw
  · exact (normalizeFieldArray_length_le p _).trans raw

theorem canonical_bounded (p height width : Nat) (within : p<2^height) (values : List Int)
    (valid : Canonical p values) (length : values.length ≤ width) : Bounded height width values :=
  ⟨length,fun value member => Nat.size_le.mpr ((cell_nat_abs p value (valid value member)).trans within)⟩

theorem dispatch_budget_count_monotone (height inputHeight degree limit small large : Nat) (within : small ≤ large) :
    SchoofReductionDispatchWork.budget height inputHeight small degree limit ≤
      SchoofReductionDispatchWork.budget height inputHeight large degree limit := by
  unfold SchoofReductionDispatchWork.budget
  split
  · unfold SchoofFastReducerWork.budget SchoofFastReducerWork.preparationBudget
    gcongr
  · unfold SchoofReductionWrapperWork.budget
    gcongr

end Cryptopals.SchoofSignedProductWork
