import LllReachedExpressionBounds62

set_option autoImplicit false

/-! Additional source charges: integer coercions, absolute-value
constructors, norm guards, integer row arithmetic and data/index moves.
These use the established elementary integer bit model. -/
namespace Cryptopals.LllConstructionCharges62

open LllRawPairBounds62 LllCanonicalArithmetic62 LllNormalizationWork62 LllScalarWork62
open LllMagnitudeBits62

def constructorBudget (bits : Nat) : Nat := (2 * bits + 7) ^ 3
def integerConstructor (value : Int) : Nat := normalizationCost ⟨value, 1⟩
def absoluteConstructor (value : Rat) : Nat := normalizationCost ⟨|value.num|, value.den⟩
def guardWork (value : Rat) : Nat := normalizationCost ⟨0, 1⟩ +
  comparisonCost (canonical value) (canonical 0) + 1
def guardBudget (bits : Nat) : Nat := 31 + operationBudget bits + 1

def integerRowWork (current previous multiple : Int) : Nat :=
  integerCharge multiple previous + integerCharge current (multiple * previous) + 1
def integerRowBudget (bits : Nat) : Nat := 2 * (4 * bits + 3) ^ 2 + 1

def moveWork (pair : LllRationalPair62.Pair) (rows columns : Nat) : Nat :=
  pair.numerator.natAbs.size + pair.denominator.natAbs.size + rows.size + columns.size + 1
def bookkeepingUnit (rows columns bits : Nat) : Nat := 32 * (rows + columns + 1) * (bits + 1)

theorem constructor_budget_mono (first second : Nat) (order : first ≤ second) :
    constructorBudget first ≤ constructorBudget second := Nat.pow_le_pow_left (by omega) 3

theorem integer_constructor_bound (value : Int) (bits : Nat) (bounded : |value| ≤ (2 : Int) ^ bits) :
    integerConstructor value ≤ constructorBudget bits :=
  normalization_cost_bound _ bits (integer_height value bits bounded)

theorem absolute_constructor_bound (value : Rat) (bits : Nat) (bounded : Height (canonical value) bits) :
    absoluteConstructor value ≤ constructorBudget bits := by
  apply normalization_cost_bound
  exact ⟨by simpa only [canonical, abs_abs] using bounded.1, bounded.2⟩

theorem guard_work_bound (value : Rat) (bits : Nat) (bounded : Height (canonical value) bits) :
    guardWork value ≤ guardBudget bits := by
  have zero : Height (canonical (0 : Rat)) 0 := integer_pair_height 0 0 (by norm_num)
  have compare := comparison_cost_bound _ _ bits 0 bounded zero
  simp only [Nat.add_zero] at compare
  unfold guardWork guardBudget
  rw [zero_normalization_cost]
  omega

theorem integer_row_work_bound (current previous multiple : Int) (bits : Nat)
    (a : |current| ≤ (2 : Int) ^ bits) (b : |previous| ≤ (2 : Int) ^ bits)
    (c : |multiple| ≤ (2 : Int) ^ bits) : integerRowWork current previous multiple ≤ integerRowBudget bits := by
  have product := integer_product_binary multiple previous bits bits c b
  have exponent : bits + bits = 2 * bits := by omega
  rw [exponent] at product
  have currentBound := le_trans a (pow_le_pow_right₀ (by norm_num : (1 : Int) ≤ 2) (by omega : bits ≤ 2 * bits))
  have multiply := integer_charge_bound multiple previous bits c b
  have subtract := integer_charge_bound current (multiple * previous) (2 * bits) currentBound product
  have monotone : (2 * bits + 3) ^ 2 ≤ (4 * bits + 3) ^ 2 := Nat.pow_le_pow_left (by omega) 2
  unfold integerRowWork integerRowBudget
  nlinarith

theorem natural_index_size (value : Nat) : value.size ≤ value := Nat.size_le.mpr value.lt_two_pow_self

theorem move_work_bound (pair : LllRationalPair62.Pair) (rows columns bits : Nat) (bounded : Height pair bits) :
    moveWork pair rows columns ≤ 2 * bits + rows + columns + 3 := by
  have magnitudes := height_nat_abs pair bits bounded
  have numerator := Nat.size_le.mpr (endpoint_strict _ bits magnitudes.1)
  have denominator := Nat.size_le.mpr (endpoint_strict _ bits magnitudes.2)
  have rowSize := natural_index_size rows
  have columnSize := natural_index_size columns
  unfold moveWork
  omega

theorem eight_moves_bounded (pair : LllRationalPair62.Pair) (rows columns bits : Nat) (bounded : Height pair bits) :
    8 * moveWork pair rows columns ≤ bookkeepingUnit rows columns bits := by
  have move := move_work_bound pair rows columns bits bounded
  unfold bookkeepingUnit
  nlinarith

theorem bookkeeping_positive (rows columns bits : Nat) : 1 ≤ bookkeepingUnit rows columns bits := by
  have positive : 0 < bookkeepingUnit rows columns bits := by unfold bookkeepingUnit; positivity
  omega

end Cryptopals.LllConstructionCharges62
