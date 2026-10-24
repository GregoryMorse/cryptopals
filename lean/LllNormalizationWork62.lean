import EuclideanWorkBound
import LllNormalizationBounds62

set_option autoImplicit false

/-! Source normalization in an explicit elementary bit-cost model. The
handwritten Euclidean recurrence and both exact cancellation divisions are
charged using their actual operand bit lengths. Runtime library timings
and implementations of primitive arbitrary-precision integers are not assumed. -/
namespace Cryptopals.LllNormalizationWork62

open LllRationalPair62 LllRationalNormalization62 LllRawPairBounds62 LllNormalizationBounds62
open EuclideanWorkBound

def commonNatural (pair : Pair) : Nat :=
  SubgroupArithmetic57.gcdLoop pair.numerator.natAbs pair.denominator.natAbs

def normalizationCost (pair : Pair) : Nat :=
  if pair.denominator = 0 then 1
  else cost pair.numerator.natAbs pair.denominator.natAbs +
    divisionCharge pair.numerator.natAbs (commonNatural pair) +
    divisionCharge pair.denominator.natAbs (commonNatural pair) +
    6 * (pair.numerator.natAbs.size + pair.denominator.natAbs.size + 1)

theorem endpoint_strict (value bits : Nat) (bounded : value ≤ 2 ^ bits) : value < 2 ^ (bits + 1) := by
  rw [pow_succ]
  have positive : 0 < (2 : Nat) ^ bits := by positivity
  omega

theorem height_nat_abs (pair : Pair) (bits : Nat) (bounded : Height pair bits) :
    pair.numerator.natAbs ≤ 2 ^ bits ∧ pair.denominator.natAbs ≤ 2 ^ bits := by
  constructor
  · have bound : (pair.numerator.natAbs : Int) ≤ (2 : Int) ^ bits := by
      simpa only [Int.natCast_natAbs] using bounded.1
    exact_mod_cast bound
  · have bound : (pair.denominator.natAbs : Int) ≤ (2 : Int) ^ bits := by
      simpa only [Int.natCast_natAbs] using bounded.2
    exact_mod_cast bound

theorem positive_pair_abs_operands (numerator denominator : Int) :
    (positivePair numerator denominator).numerator.natAbs = numerator.natAbs ∧
      (positivePair numerator denominator).denominator.natAbs = denominator.natAbs := by
  by_cases negative : denominator < 0 <;> simp only [positivePair, negative, ite_true, ite_false, Int.natAbs_neg, and_self]

theorem counted_normalization_gcd (numerator denominator : Int) :
    ((counted numerator.natAbs denominator.natAbs).1 : Int) = common (positivePair numerator denominator) := by
  rw [counted_value]
  simp only [common, (positive_pair_abs_operands numerator denominator).1,
    (positive_pair_abs_operands numerator denominator).2]

theorem common_natural_bound (pair : Pair) (nonzero : pair.denominator ≠ 0) :
    commonNatural pair ≤ pair.denominator.natAbs := by
  have positive : 0 < pair.denominator.natAbs := by
    apply Nat.pos_of_ne_zero
    intro zero
    exact nonzero (Int.natAbs_eq_zero.mp zero)
  rw [commonNatural, SubgroupArithmetic57.gcd_loop_correct]
  exact Nat.le_of_dvd positive (Nat.gcd_dvd_right _ _)

theorem normalization_gcd_steps (pair : Pair) (bits : Nat) (bounded : Height pair bits) :
    steps pair.numerator.natAbs pair.denominator.natAbs ≤ 2 * bits + 3 := by
  have bounds := height_nat_abs pair bits bounded
  have count := steps_binary_bound pair.numerator.natAbs pair.denominator.natAbs (bits + 1)
    (endpoint_strict _ bits bounds.2)
  omega

theorem normalization_cost_bound (pair : Pair) (bits : Nat) (bounded : Height pair bits) :
    normalizationCost pair ≤ (2 * bits + 7) ^ 3 := by
  by_cases zero : pair.denominator = 0
  · rw [normalizationCost, ite_eq_left zero]
    exact one_le_pow₀ (by omega)
  · have bounds := height_nat_abs pair bits bounded
    have numeratorStrict := endpoint_strict _ bits bounds.1
    have denominatorStrict := endpoint_strict _ bits bounds.2
    have gcdStrict := lt_of_le_of_lt (common_natural_bound pair zero) denominatorStrict
    have gcdCost := cost_binary_bound _ _ (bits + 1) numeratorStrict denominatorStrict
    have firstDivision := division_charge_bound _ _ (bits + 1) numeratorStrict gcdStrict
    have secondDivision := division_charge_bound _ _ (bits + 1) denominatorStrict gcdStrict
    have numeratorSize := Nat.size_le.mpr numeratorStrict
    have denominatorSize := Nat.size_le.mpr denominatorStrict
    rw [normalizationCost, ite_eq_right zero]
    nlinarith

end Cryptopals.LllNormalizationWork62
