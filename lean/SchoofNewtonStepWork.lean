import SchoofNewtonCanonicalStep

set_option autoImplicit false

/-! Actual state-dependent arithmetic charges of both native Newton
policies. Raw Python product cells may exceed the field modulus; their
derived Karatsuba bit envelope is used before the correction modulo. -/
namespace Cryptopals.SchoofNewtonStepWork

open SchoofIntBridge SchoofCanonicalCoefficients SchoofFixedCanonicalArrays
open SchoofNewtonCanonicalStep SchoofPolynomialArithmeticWork SchoofSchoolbookWork

def productCost (csharp : Bool) (p : Nat) (left right : List Int) : Nat :=
  if csharp then SchoofKaratsubaBitBudget.normalizedCost false p left right
  else SchoofKaratsubaRecursiveWork.cost true left right

theorem product_cost_bound (csharp : Bool) (p bits limit : Nat) (within : p<2^bits)
    (left right : List Int) (leftBound : left.length ≤ limit) (rightBound : right.length ≤ limit)
    (hl : Canonical p left) (hr : Canonical p right) : productCost csharp p left right ≤ multiplicationBudget bits limit := by
  cases csharp
  · have projection : SchoofKaratsubaRecursiveWork.cost true left right ≤ SchoofKaratsubaBitBudget.normalizedCost true p left right := Nat.le_add_right _ _
    exact projection.trans (multiplication_cost_bound true p bits limit within left right leftBound rightBound hl hr)
  · exact multiplication_cost_bound false p bits limit within left right leftBound rightBound hl hr

theorem cell_bits (values : List Int) (bits index : Nat)
    (bounded : ∀ value ∈ values, value.natAbs.size ≤ bits) : (cell values index).natAbs.size ≤ bits := by
  by_cases within : index<values.length
  · simpa only [cell,lookup,List.getElem?_eq_getElem within,Option.getD_some] using bounded values[index] (List.getElem_mem within)
  · have outside : values[index]?=none := List.getElem?_eq_none (by omega)
    simp only [cell,lookup,outside,Option.getD_none,Int.natAbs_zero,Nat.size_zero,Nat.zero_le]

theorem raw_coefficient_bits (p bits limit : Nat) (within : p<2^bits) (left right : List Int)
    (leftBound : left.length ≤ limit) (rightBound : right.length ≤ limit) (hl : Canonical p left) (hr : Canonical p right) :
    ∀ value ∈ SchoofKaratsubaSource.run left right, value.natAbs.size ≤ convolutionBits bits limit := by
  intro value member
  have size := SchoofKaratsubaBitBudget.output_coefficient_bits left right bits bits
    (fun next occurs => (cell_nat_abs p next (hl next occurs)).trans within)
    (fun next occurs => (cell_nat_abs p next (hr next occurs)).trans within) value member
  exact size.trans (multiplication_bits_bound bits limit left right leftBound rightBound)

theorem product_cell_bits (csharp : Bool) (p bits limit : Nat) (positive : 0<p) (within : p<2^bits)
    (left right : List Int) (leftBound : left.length ≤ limit) (rightBound : right.length ≤ limit)
    (hl : Canonical p left) (hr : Canonical p right) (index : Nat) :
    (cell (product csharp p left right) index).natAbs.size ≤ convolutionBits bits limit := by
  cases csharp
  · exact cell_bits _ _ index (raw_coefficient_bits p bits limit within left right leftBound rightBound hl hr)
  · have valid := cell_canonical p positive (normalizeFieldArray p (SchoofKaratsubaSource.run left right)) index
      (normalized_canonical p positive _)
    have size := Nat.size_le.mpr ((cell_nat_abs p _ valid).trans within)
    change (cell (normalizeFieldArray p (SchoofKaratsubaSource.run left right)) index).natAbs.size ≤ convolutionBits bits limit
    unfold convolutionBits
    omega

def constant (index : Nat) : Int := if index=0 then 2 else 0

theorem constant_absolute (index : Nat) : (constant index).natAbs ≤ 2 := by
  unfold constant
  split <;> decide

theorem constant_sub_bits (value : Int) (bits index : Nat) (bounded : value.natAbs.size ≤ bits) :
    (constant index-value).natAbs.size ≤ bits+2 := by
  have difference := Int.natAbs_sub_le (constant index) value
  have first := constant_absolute index
  have second := Nat.size_le.mp bounded
  have one : 1≤2^bits := Nat.succ_le_of_lt (pow_pos (by decide : 0<(2:Nat)) _)
  apply Nat.size_le.mpr
  rw [pow_add]
  norm_num only [pow_two] at *
  nlinarith

def correctionCellCost (p : Nat) (values : List Int) (index : Nat) : Nat :=
  charge (constant index) (cell values index)+charge (constant index-cell values index) p+6

def correctionCost (p width : Nat) (values : List Int) : Nat :=
  ((List.range width).map (correctionCellCost p values)).sum+1

def correctionUnit (bits coefficientBits : Nat) : Nat := (coefficientBits+3)^2+(coefficientBits+bits+3)^2+6

theorem correction_cost_bound (p bits width coefficientBits : Nat) (within : p<2^bits) (values : List Int)
    (bounded : ∀ index<width, (cell values index).natAbs.size ≤ coefficientBits) :
    correctionCost p width values ≤ width*correctionUnit bits coefficientBits+1 := by
  have all := SchoofSubtractionRowWork.sum_map_bound (List.range width) (correctionCellCost p values) (correctionUnit bits coefficientBits) (by
    intro index member
    have size := bounded index (List.mem_range.mp member)
    have constantSize : (constant index).natAbs.size ≤ 2 := Nat.size_le.mpr (by have absolute := constant_absolute index; omega)
    have subtract := SchoofSubtractionRowWork.charge_of_sizes (constant index) (cell values index) 2 coefficientBits constantSize size
    have modulo := SchoofSubtractionRowWork.charge_of_sizes (constant index-cell values index) p (coefficientBits+2) bits
      (constant_sub_bits _ _ index size) (Nat.size_le.mpr within)
    unfold correctionCellCost correctionUnit
    nlinarith)
  simpa only [correctionCost,List.length_range] using Nat.add_le_add_right all 1

def retainCost (csharp : Bool) (p width : Nat) (values : List Int) : Nat :=
  (if csharp then 0 else normalizationCost p (values.take width))+width+1

def retainUnit (bits coefficientBits : Nat) : Nat := (coefficientBits+bits+1)^2+2

theorem retain_cost_bound (csharp : Bool) (p bits width coefficientBits : Nat) (within : p<2^bits)
    (values : List Int) (bounded : ∀ value ∈ values, value.natAbs.size ≤ coefficientBits) :
    retainCost csharp p width values ≤ width*(retainUnit bits coefficientBits+1)+2 := by
  cases csharp
  · have normalize := SchoofDivisionWrapperWork.normalization_pointwise p bits coefficientBits within (values.take width)
      (fun value member => bounded value (List.mem_of_mem_take member))
    have lengthBound : (values.take width).length ≤ width := List.length_take_le _ _
    have multiplied := Nat.mul_le_mul_right ((coefficientBits+bits+1)^2+2) lengthBound
    change normalizationCost p (values.take width)+width+1 ≤ _
    unfold retainUnit
    simp only [Nat.mul_add] at *
    omega
  · change 0+width+1 ≤ _
    have nonnegative : 0≤width*retainUnit bits coefficientBits := Nat.zero_le _
    rw [Nat.mul_add,Nat.mul_one]
    omega

def stepCost (csharp : Bool) (p : Nat) (a inverse : List Int) (width : Nat) : Nat :=
  let first := product csharp p (a.take width) inverse
  let corrected := correction csharp p a inverse width
  let rawGrown := SchoofKaratsubaSource.run inverse corrected
  productCost csharp p (a.take width) inverse+correctionCost p width first+
    productCost csharp p inverse corrected+retainCost csharp p width rawGrown+(a.take width).length+width+3

def stepBudget (bits limit : Nat) : Nat :=
  2*multiplicationBudget bits limit+
    limit*(correctionUnit bits (convolutionBits bits limit)+retainUnit bits (convolutionBits bits limit)+3)+6

theorem step_cost_bound (csharp : Bool) (p bits limit : Nat) (positive : 0<p) (within : p<2^bits)
    (a inverse : List Int) (width : Nat) (widthBound : width ≤ limit) (inverseBound : inverse.length ≤ limit)
    (aValid : Canonical p a) (inverseValid : Canonical p inverse) :
    stepCost csharp p a inverse width ≤ stepBudget bits limit := by
  have aTakeBound : (a.take width).length ≤ limit := (List.length_take_le _ _).trans widthBound
  have aTakeValid := take_canonical p a width aValid
  have firstCost := product_cost_bound csharp p bits limit within (a.take width) inverse aTakeBound inverseBound aTakeValid inverseValid
  have cellsBound := product_cell_bits csharp p bits limit positive within (a.take width) inverse aTakeBound inverseBound aTakeValid inverseValid
  have correctionWork := correction_cost_bound p bits width (convolutionBits bits limit) within
    (product csharp p (a.take width) inverse) (fun index _ => cellsBound index)
  have correctionSize : (correction csharp p a inverse width).length ≤ limit := by rw [correction_length]; exact widthBound
  have correctionValid := correction_canonical csharp p positive a inverse width
  have secondCost := product_cost_bound csharp p bits limit within inverse (correction csharp p a inverse width)
    inverseBound correctionSize inverseValid correctionValid
  have retained := retain_cost_bound csharp p bits width (convolutionBits bits limit) within
    (SchoofKaratsubaSource.run inverse (correction csharp p a inverse width))
      (raw_coefficient_bits p bits limit within inverse (correction csharp p a inverse width) inverseBound correctionSize inverseValid correctionValid)
  have correctionProduct := Nat.mul_le_mul_right (correctionUnit bits (convolutionBits bits limit)) widthBound
  have retainedProduct := Nat.mul_le_mul_right (retainUnit bits (convolutionBits bits limit)+1) widthBound
  unfold stepCost stepBudget
  dsimp only
  simp only [Nat.mul_add] at *
  omega

end Cryptopals.SchoofNewtonStepWork
