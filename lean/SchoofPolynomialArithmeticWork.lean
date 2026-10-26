import SchoofPolynomialArrayBounds

set_option autoImplicit false

/-! Source-sized canonical polynomial arithmetic budgets for composing
Euclid. Native negation, padded addition, full guarded Karatsuba and
normalization/trimming are charged, including discarded products. -/
namespace Cryptopals.SchoofPolynomialArithmeticWork

open SchoofIntBridge SchoofTorsionRing SchoofCanonicalCoefficients SchoofSchoolbookWork
open SchoofPolynomialArrayBounds

def negCellCost (p : Nat) (value : Int) : Nat := charge (-1) value + charge (-value) p + 4

def negCost (p : Nat) (values : List Int) : Nat :=
  (values.map (negCellCost p)).sum +
    (SchoofTrimWork.run (reduceIntegerCoefficients p (values.map (fun value => -value)))).checks + 1

def negBudget (bits count : Nat) : Nat := count*((bits+2)^2+(2*bits+1)^2+5)+2

theorem neg_cell_bound (p bits : Nat) (within : p<2^bits) (value : Int) (valid : Cell p value) :
    negCellCost p value ≤ (bits+2)^2+(2*bits+1)^2+4 := by
  have valueBits := Nat.size_le.mpr ((cell_nat_abs p value valid).trans within)
  have signBits : (-1:Int).natAbs.size ≤ 1 := by decide
  have sign := SchoofSubtractionRowWork.charge_of_sizes (-1) value 1 bits signBits valueBits
  have modulo := SchoofSubtractionRowWork.charge_of_sizes (-value) p bits bits
    (by simpa only [Int.natAbs_neg] using valueBits) (Nat.size_le.mpr within)
  unfold negCellCost
  nlinarith

theorem neg_cost_bound (p bits : Nat) (within : p<2^bits) (values : List Int) (valid : Canonical p values) :
    negCost p values ≤ negBudget bits values.length := by
  have cells := SchoofSubtractionRowWork.sum_map_bound values (negCellCost p)
    ((bits+2)^2+(2*bits+1)^2+4) (fun value member => neg_cell_bound p bits within value (valid value member))
  have trim := SchoofTrimWork.checks_bound (reduceIntegerCoefficients p (values.map (fun value => -value)))
  rw [show (reduceIntegerCoefficients p (values.map (fun value => -value))).length = values.length by
    simp only [reduceIntegerCoefficients,List.length_map]] at trim
  unfold negCost negBudget
  simp only [Nat.mul_add] at *
  omega

def lookup (values : List Int) (index : Nat) : Int := values[index]?.getD 0

theorem lookup_cell (p : Nat) (positive : 0<p) (values : List Int) (index : Nat) (valid : Canonical p values) :
    Cell p (lookup values index) := by
  by_cases within : index < values.length
  · simpa only [lookup,List.getElem?_eq_getElem within,Option.getD_some,List.get_eq_getElem] using get_cell p values index within valid
  · have outside : values[index]? = none := List.getElem?_eq_none (by omega)
    simp only [lookup,outside,Option.getD_none]
    exact ⟨le_refl _,by exact_mod_cast positive⟩

def addCellCost (p : Nat) (left right : Int) : Nat := charge left right + charge (left+right) p + 5

def addCost (p : Nat) (left right : List Int) : Nat :=
  ((List.range (max left.length right.length)).map
    (fun index => addCellCost p (lookup left index) (lookup right index))).sum +
    (SchoofTrimWork.run (reduceIntegerCoefficients p (addCoefficientLists left right))).checks + 1

def addBudget (bits count : Nat) : Nat := count*((2*bits+1)^2+(2*bits+2)^2+6)+2

theorem sum_bits (p bits : Nat) (within : p<2^bits) (left right : Int)
    (hl : Cell p left) (hr : Cell p right) : (left+right).natAbs.size ≤ bits+1 := by
  have nonnegative : 0≤left+right := add_nonneg hl.1 hr.1
  have absolute : (left+right).natAbs = left.natAbs+right.natAbs := by
    exact Int.natAbs_add_of_nonneg hl.1 hr.1
  rw [absolute]
  apply Nat.size_le.mpr
  have l := (cell_nat_abs p left hl).trans within
  have r := (cell_nat_abs p right hr).trans within
  rw [pow_succ]
  omega

theorem add_cell_bound (p bits : Nat) (within : p<2^bits) (left right : Int)
    (hl : Cell p left) (hr : Cell p right) : addCellCost p left right ≤ (2*bits+1)^2+(2*bits+2)^2+5 := by
  have l := Nat.size_le.mpr ((cell_nat_abs p left hl).trans within)
  have r := Nat.size_le.mpr ((cell_nat_abs p right hr).trans within)
  have addition := SchoofSubtractionRowWork.charge_of_sizes left right bits bits l r
  have modulo := SchoofSubtractionRowWork.charge_of_sizes (left+right) p (bits+1) bits
    (sum_bits p bits within left right hl hr) (Nat.size_le.mpr within)
  unfold addCellCost
  nlinarith

theorem raw_add_length (left right : List Int) :
    (addCoefficientLists left right).length = max left.length right.length := by
  induction left generalizing right with
  | nil => simp [addCoefficientLists]
  | cons head rest ih =>
      cases right with
      | nil => simp [addCoefficientLists]
      | cons next tail => simp only [addCoefficientLists,List.length_cons,ih]; omega

theorem add_cost_bound (p bits : Nat) (positive : 0<p) (within : p<2^bits) (left right : List Int)
    (hl : Canonical p left) (hr : Canonical p right) : addCost p left right ≤ addBudget bits (max left.length right.length) := by
  have cells := SchoofSubtractionRowWork.sum_map_bound (List.range (max left.length right.length))
    (fun index => addCellCost p (lookup left index) (lookup right index)) ((2*bits+1)^2+(2*bits+2)^2+5)
    (fun index _ => add_cell_bound p bits within _ _ (lookup_cell p positive left index hl) (lookup_cell p positive right index hr))
  have trim := SchoofTrimWork.checks_bound (reduceIntegerCoefficients p (addCoefficientLists left right))
  rw [show (reduceIntegerCoefficients p (addCoefficientLists left right)).length = max left.length right.length by
    simp only [reduceIntegerCoefficients,List.length_map,raw_add_length]] at trim
  simp only [List.length_range] at cells
  unfold addCost addBudget
  simp only [Nat.mul_add] at *
  omega

def differenceCost (skip : Bool) (p : Nat) (oldC quotient coefficient : List Int) : Nat :=
  let product := multiplyIntegerLoops p quotient coefficient
  SchoofKaratsubaBitBudget.normalizedCost skip p quotient coefficient + negCost p product +
    addCost p oldC (sourceIntegerNeg p product)

def convolutionBits (bits limit : Nat) : Nat := 5*limit.size+2*bits+4

def multiplicationBudget (bits limit : Nat) : Nat :=
  let width := convolutionBits bits limit
  64*(limit+1)^2*SchoofKaratsubaNodeWork.unit width +
    (2*limit)*((width+bits+1)^2+2)+1

theorem multiplication_bits_bound (bits limit : Nat) (left right : List Int)
    (leftBound : left.length ≤ limit) (rightBound : right.length ≤ limit) :
    SchoofKaratsubaBitBudget.bits left right bits bits ≤ convolutionBits bits limit := by
  have leftSize := Nat.size_le_size leftBound
  have rightSize := Nat.size_le_size rightBound
  have depthSize := Nat.size_le_size (show max left.length right.length ≤ limit by omega)
  unfold SchoofKaratsubaBitBudget.bits SchoofKaratsubaBitBudget.depth convolutionBits
  omega

theorem unit_monotone (small large : Nat) (within : small ≤ large) :
    SchoofKaratsubaNodeWork.unit small ≤ SchoofKaratsubaNodeWork.unit large := by
  have square := Nat.pow_le_pow_left (show 2*small+1 ≤ 2*large+1 by omega) 2
  unfold SchoofKaratsubaNodeWork.unit SchoofSchoolbookWork.updateBudget
  omega

theorem multiplication_cost_bound (skip : Bool) (p bits limit : Nat) (within : p<2^bits)
    (left right : List Int) (leftBound : left.length ≤ limit) (rightBound : right.length ≤ limit)
    (hl : Canonical p left) (hr : Canonical p right) :
    SchoofKaratsubaBitBudget.normalizedCost skip p left right ≤ multiplicationBudget bits limit := by
  have native := SchoofKaratsubaBitBudget.complete_quadratic_budget skip p left right bits bits
    (fun value member => (cell_nat_abs p value (hl value member)).trans within)
    (fun value member => (cell_nat_abs p value (hr value member)).trans within)
  have widths := multiplication_bits_bound bits limit left right leftBound rightBound
  have units := unit_monotone _ _ widths
  have lengths : max left.length right.length ≤ limit := by omega
  have squares := Nat.pow_le_pow_left (Nat.add_le_add_right lengths 1) 2
  have core := Nat.mul_le_mul (Nat.mul_le_mul_left 64 squares) units
  have normalizationBits := Nat.pow_le_pow_left
    (show SchoofKaratsubaBitBudget.bits left right bits bits+p.size+1 ≤ convolutionBits bits limit+bits+1 by
      have size := Nat.size_le.mpr within; omega) 2
  have normalization := Nat.mul_le_mul (show left.length+right.length ≤ 2*limit by omega)
    (Nat.add_le_add_right normalizationBits 2)
  unfold SchoofKaratsubaBitBudget.quadraticBudget at native
  unfold multiplicationBudget
  dsimp only at native ⊢
  omega

def differenceBudget (bits limit : Nat) : Nat :=
  multiplicationBudget bits limit + negBudget bits limit + addBudget bits limit

theorem difference_cost_bound (skip : Bool) (p bits limit : Nat) (positive : 0<p) (within : p<2^bits)
    (oldC quotient coefficient : List Int)
    (oldBound : oldC.length ≤ limit) (quotientBound : quotient.length ≤ limit) (coefficientBound : coefficient.length ≤ limit)
    (productBound : (multiplyIntegerLoops p quotient coefficient).length ≤ limit)
    (oldValid : Canonical p oldC) (quotientValid : Canonical p quotient) (coefficientValid : Canonical p coefficient) :
    differenceCost skip p oldC quotient coefficient ≤ differenceBudget bits limit := by
  let product := multiplyIntegerLoops p quotient coefficient
  change product.length ≤ limit at productBound
  have productValid := canonical_cells p positive product (product_canonical p quotient coefficient)
  have productCost := multiplication_cost_bound skip p bits limit within quotient coefficient quotientBound coefficientBound quotientValid coefficientValid
  have negationCost := neg_cost_bound p bits within product productValid
  have negationValid := canonical_cells p positive (sourceIntegerNeg p product) (source_neg_canonical p product)
  have additionCost := add_cost_bound p bits positive within oldC (sourceIntegerNeg p product) oldValid negationValid
  have negatedLength := source_neg_length p product
  have negationProduct := Nat.mul_le_mul_right ((bits+2)^2+(2*bits+1)^2+5) productBound
  have additionProduct := Nat.mul_le_mul_right ((2*bits+1)^2+(2*bits+2)^2+6)
    (show max oldC.length (sourceIntegerNeg p product).length ≤ limit by omega)
  unfold differenceCost differenceBudget negBudget addBudget at *
  dsimp only [product] at *
  omega

end Cryptopals.SchoofPolynomialArithmeticWork
