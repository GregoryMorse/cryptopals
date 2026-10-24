import LllNormalizationWork62
import LllRoundingBounds62

set_option autoImplicit false

/-! Literal manual rational-operation work in the stated elementary bit
model. The formulas count raw integer products/sums/comparisons, actual
gcd normalization, and Python's extra subtraction normalization. -/
namespace Cryptopals.LllScalarWork62

open LllRationalPair62 LllRationalNormalization62 LllRawPairBounds62
open LllNormalizationBounds62 LllNormalizationWork62 LllRoundingBounds62 EuclideanWorkBound

def integerCharge (left right : Int) : Nat := divisionCharge left.natAbs right.natAbs
def operationBudget (bits : Nat) : Nat := (2 * bits + 9) ^ 3
def scalarBudget (bits : Nat) : Nat := 4 * operationBudget bits

def addCost (first second : Pair) : Nat :=
  integerCharge first.numerator second.denominator + integerCharge second.numerator first.denominator +
    integerCharge first.denominator second.denominator +
    integerCharge (first.numerator * second.denominator) (second.numerator * first.denominator) +
    normalizationCost (add first second)

def subCost (first second : Pair) : Nat :=
  integerCharge first.numerator second.denominator + integerCharge second.numerator first.denominator +
    integerCharge first.denominator second.denominator +
    integerCharge (first.numerator * second.denominator) (second.numerator * first.denominator) +
    normalizationCost (directSub first second)

def mulCost (first second : Pair) : Nat :=
  integerCharge first.numerator second.numerator + integerCharge first.denominator second.denominator +
    normalizationCost (mul first second)

def divCost (first second : Pair) : Nat :=
  integerCharge first.numerator second.denominator + integerCharge first.denominator second.numerator +
    normalizationCost (div first second)

def negCost (pair : Pair) : Nat := pair.numerator.natAbs.size + 1 + normalizationCost (neg pair)

def comparisonCost (first second : Pair) : Nat :=
  integerCharge first.numerator second.denominator + integerCharge second.numerator first.denominator +
    integerCharge (first.numerator * second.denominator) (second.numerator * first.denominator) + 1

def pythonSubCost (first second : Pair) : Nat := negCost second +
  match normalizedNeg second with
  | none => 0
  | some negative => addCost first negative

def roundingCost (pair : Pair) : Nat :=
  let numerator := |pair.numerator|
  let remainder := numerator % pair.denominator
  let quotient := numerator / pair.denominator
  2 * integerCharge numerator pair.denominator + integerCharge 2 remainder +
    integerCharge pair.denominator (2 * remainder) + integerCharge quotient 1 +
    comparisonCost pair ⟨0, 1⟩ + normalizationCost ⟨0, 1⟩ +
    6 * (pair.numerator.natAbs.size + pair.denominator.natAbs.size + 1)

theorem integer_charge_bound (left right : Int) (bits : Nat)
    (leftBound : |left| ≤ (2 : Int) ^ bits) (rightBound : |right| ≤ (2 : Int) ^ bits) :
    integerCharge left right ≤ (2 * bits + 3) ^ 2 := by
  have leftAbs : left.natAbs ≤ (2 : Nat) ^ bits := by
    have : (left.natAbs : Int) ≤ (2 : Int) ^ bits := by simpa only [Int.natCast_natAbs] using leftBound
    exact_mod_cast this
  have rightAbs : right.natAbs ≤ (2 : Nat) ^ bits := by
    have : (right.natAbs : Int) ≤ (2 : Int) ^ bits := by simpa only [Int.natCast_natAbs] using rightBound
    exact_mod_cast this
  have result := division_charge_bound left.natAbs right.natAbs (bits + 1)
    (endpoint_strict _ bits leftAbs) (endpoint_strict _ bits rightAbs)
  have equality : 2 * (bits + 1) + 1 = 2 * bits + 3 := by omega
  simpa only [integerCharge, equality] using result

theorem operation_budget_mono (first second : Nat) (order : first ≤ second) : operationBudget first ≤ operationBudget second := by
  exact Nat.pow_le_pow_left (by omega) 3

theorem four_charges_budget (bits first second third fourth normalization : Nat)
    (firstBound : first ≤ (2 * bits + 3) ^ 2) (secondBound : second ≤ (2 * bits + 3) ^ 2)
    (thirdBound : third ≤ (2 * bits + 3) ^ 2) (fourthBound : fourth ≤ (2 * bits + 3) ^ 2)
    (normalBound : normalization ≤ (2 * bits + 7) ^ 3) :
    first + second + third + fourth + normalization ≤ operationBudget bits := by
  unfold operationBudget
  have expansion : (2 * bits + 9) ^ 3 = (2 * bits + 7) ^ 3 +
      4 * (2 * bits + 3) ^ 2 + (8 * bits ^ 2 + 144 * bits + 350) := by ring
  rw [expansion]
  omega

theorem add_cost_bound (first second : Pair) (firstBits secondBits : Nat)
    (firstBound : Height first firstBits) (secondBound : Height second secondBits) :
    addCost first second ≤ operationBudget (firstBits + secondBits + 1) := by
  let bits := firstBits + secondBits + 1
  have a := height_mono first firstBits bits firstBound (by dsimp [bits]; omega)
  have b := height_mono second secondBits bits secondBound (by dsimp [bits]; omega)
  have cross := comparison_cross_products first second firstBits secondBits firstBound secondBound
  have power : (2 : Int) ^ (firstBits + secondBits) ≤ 2 ^ bits := pow_le_pow_right₀ (by norm_num) (by dsimp [bits]; omega)
  exact four_charges_budget bits _ _ _ _ _
    (integer_charge_bound _ _ bits a.1 b.2) (integer_charge_bound _ _ bits b.1 a.2)
    (integer_charge_bound _ _ bits a.2 b.2)
    (integer_charge_bound _ _ bits (le_trans cross.1 power) (le_trans cross.2 power))
    (normalization_cost_bound _ bits (add_height first second firstBits secondBits firstBound secondBound))

theorem sub_cost_bound (first second : Pair) (firstBits secondBits : Nat)
    (firstBound : Height first firstBits) (secondBound : Height second secondBits) :
    subCost first second ≤ operationBudget (firstBits + secondBits + 1) := by
  let bits := firstBits + secondBits + 1
  have a := height_mono first firstBits bits firstBound (by dsimp [bits]; omega)
  have b := height_mono second secondBits bits secondBound (by dsimp [bits]; omega)
  have cross := comparison_cross_products first second firstBits secondBits firstBound secondBound
  have power : (2 : Int) ^ (firstBits + secondBits) ≤ 2 ^ bits := pow_le_pow_right₀ (by norm_num) (by dsimp [bits]; omega)
  exact four_charges_budget bits _ _ _ _ _
    (integer_charge_bound _ _ bits a.1 b.2) (integer_charge_bound _ _ bits b.1 a.2)
    (integer_charge_bound _ _ bits a.2 b.2)
    (integer_charge_bound _ _ bits (le_trans cross.1 power) (le_trans cross.2 power))
    (normalization_cost_bound _ bits (sub_height first second firstBits secondBits firstBound secondBound))

theorem mul_cost_bound (first second : Pair) (firstBits secondBits : Nat)
    (firstBound : Height first firstBits) (secondBound : Height second secondBits) :
    mulCost first second ≤ operationBudget (firstBits + secondBits) := by
  let bits := firstBits + secondBits
  have a := height_mono first firstBits bits firstBound (by dsimp [bits]; omega)
  have b := height_mono second secondBits bits secondBound (by dsimp [bits]; omega)
  have result := four_charges_budget bits _ _ 0 0 _
    (integer_charge_bound _ _ bits a.1 b.1) (integer_charge_bound _ _ bits a.2 b.2)
    (Nat.zero_le _) (Nat.zero_le _)
    (normalization_cost_bound _ bits (mul_height first second firstBits secondBits firstBound secondBound))
  simpa only [mulCost, bits, Nat.add_zero] using result

theorem div_cost_bound (first second : Pair) (firstBits secondBits : Nat)
    (firstBound : Height first firstBits) (secondBound : Height second secondBits) :
    divCost first second ≤ operationBudget (firstBits + secondBits) := by
  let bits := firstBits + secondBits
  have a := height_mono first firstBits bits firstBound (by dsimp [bits]; omega)
  have b := height_mono second secondBits bits secondBound (by dsimp [bits]; omega)
  have result := four_charges_budget bits _ _ 0 0 _
    (integer_charge_bound _ _ bits a.1 b.2) (integer_charge_bound _ _ bits a.2 b.1)
    (Nat.zero_le _) (Nat.zero_le _)
    (normalization_cost_bound _ bits (div_height first second firstBits secondBits firstBound secondBound))
  simpa only [divCost, bits, Nat.add_zero] using result

theorem neg_cost_bound (pair : Pair) (bits : Nat) (bounded : Height pair bits) : negCost pair ≤ operationBudget bits := by
  have absolute := height_nat_abs pair bits bounded
  have size := Nat.size_le.mpr (endpoint_strict _ bits absolute.1)
  have normalized := normalization_cost_bound (neg pair) bits (neg_height pair bits bounded)
  unfold negCost operationBudget
  nlinarith

theorem comparison_cost_quadratic (first second : Pair) (firstBits secondBits : Nat)
    (firstBound : Height first firstBits) (secondBound : Height second secondBits) :
    comparisonCost first second ≤ 3 * (2 * (firstBits + secondBits) + 3) ^ 2 + 1 := by
  let bits := firstBits + secondBits
  have a := height_mono first firstBits bits firstBound (by dsimp [bits]; omega)
  have b := height_mono second secondBits bits secondBound (by dsimp [bits]; omega)
  have cross := comparison_cross_products first second firstBits secondBits firstBound secondBound
  have left := integer_charge_bound _ _ bits a.1 b.2
  have right := integer_charge_bound _ _ bits b.1 a.2
  have compare := integer_charge_bound _ _ bits cross.1 cross.2
  dsimp only [bits] at left right compare
  unfold comparisonCost
  omega

theorem comparison_cost_bound (first second : Pair) (firstBits secondBits : Nat)
    (firstBound : Height first firstBits) (secondBound : Height second secondBits) :
    comparisonCost first second ≤ operationBudget (firstBits + secondBits) := by
  have bounded := comparison_cost_quadratic first second firstBits secondBits firstBound secondBound
  have expansion : operationBudget (firstBits + secondBits) =
      3 * (2 * (firstBits + secondBits) + 3) ^ 2 + 1 +
        (8 * (firstBits + secondBits) ^ 3 + 96 * (firstBits + secondBits) ^ 2 +
          450 * (firstBits + secondBits) + 701) := by unfold operationBudget; ring
  rw [expansion]
  omega

theorem python_sub_cost_bound (first second : Pair) (firstBits secondBits : Nat)
    (secondValid : second.denominator ≠ 0)
    (firstBound : Height first firstBits) (secondBound : Height second secondBits) :
    pythonSubCost first second ≤ scalarBudget (firstBits + secondBits + 1) := by
  obtain ⟨negative, computed, bounded, _, _, _⟩ := normalized_neg_bounded second secondBits secondValid secondBound
  have negativeCost := neg_cost_bound second secondBits secondBound
  have additionCost := add_cost_bound first negative firstBits secondBits firstBound bounded
  have monotone := operation_budget_mono secondBits (firstBits + secondBits + 1) (by omega)
  unfold pythonSubCost
  rw [computed]
  dsimp only
  unfold scalarBudget
  omega

theorem zero_normalization_cost : normalizationCost ⟨0, 1⟩ = 31 := by decide +kernel

theorem rounding_cost_bound (pair : Pair) (bits : Nat) (bounded : Height pair bits) (positive : 0 < pair.denominator) :
    roundingCost pair ≤ scalarBudget (bits + 1) := by
  let level := bits + 1
  have all := height_mono pair bits level bounded (by dsimp [level]; omega)
  have quotient := quotient_remainder_binary pair bits bounded positive
  have doubled := doubled_remainder_binary pair bits bounded positive
  have quotientBound : |(|pair.numerator| / pair.denominator)| ≤ (2 : Int) ^ level :=
    le_trans (by simpa only [abs_of_nonneg quotient.1] using quotient.2.1)
      (pow_le_pow_right₀ (by norm_num) (by dsimp [level]; omega))
  have remainderBound : |(|pair.numerator| % pair.denominator)| ≤ (2 : Int) ^ level := by
    rw [abs_of_nonneg quotient.2.2.1]
    exact le_trans (le_of_lt quotient.2.2.2) (by simpa only [abs_of_pos positive] using all.2)
  have doubledBound : |2 * (|pair.numerator| % pair.denominator)| ≤ (2 : Int) ^ level := by
    simpa only [abs_of_nonneg doubled.1] using doubled.2
  have numeratorBound : |(|pair.numerator|)| ≤ (2 : Int) ^ level := by simpa only [abs_abs] using all.1
  have division := integer_charge_bound |pair.numerator| pair.denominator level numeratorBound all.2
  have doubleCharge := integer_charge_bound 2 (|pair.numerator| % pair.denominator) level
    (by rw [abs_of_pos (by norm_num : (0 : Int) < 2)]; dsimp [level]; have : (1 : Int) ≤ 2 ^ bits := one_le_pow₀ (by norm_num); rw [pow_succ]; nlinarith)
    remainderBound
  have compareCharge := integer_charge_bound pair.denominator (2 * (|pair.numerator| % pair.denominator)) level all.2 doubledBound
  have incrementCharge := integer_charge_bound (|pair.numerator| / pair.denominator) 1 level quotientBound
    (by simpa only [abs_one] using (one_le_pow₀ (by norm_num : (1 : Int) ≤ 2) : (1 : Int) ≤ 2 ^ level))
  have zeroHeight : Height ⟨0, 1⟩ 0 := by constructor <;> norm_num
  have comparison := comparison_cost_quadratic pair ⟨0, 1⟩ bits 0 bounded zeroHeight
  have absolute := height_nat_abs pair bits bounded
  have numeratorSize := Nat.size_le.mpr (endpoint_strict _ bits absolute.1)
  have denominatorSize := Nat.size_le.mpr (endpoint_strict _ bits absolute.2)
  dsimp only [roundingCost]
  rw [zero_normalization_cost]
  unfold scalarBudget operationBudget
  dsimp [level] at *
  nlinarith

end Cryptopals.LllScalarWork62
