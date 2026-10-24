import Mathlib.Data.Rat.Lemmas
import Mathlib.Algebra.Order.BigOperators.Ring.Finset
import Mathlib.Algebra.Order.Ring.Abs
import Mathlib.Tactic.Linarith
import Mathlib.Tactic.Ring

set_option autoImplicit false

/-! A proved integer common denominator gives bounds on the actual
normalized Rat denominator and numerator. Rational value bounds alone
are never used to infer denominator bounds. -/
namespace Cryptopals.RationalCommonDenominator

open scoped BigOperators

def HasDenominator (value : Rat) (denominator : Int) : Prop :=
  ∃ numerator : Int, value * (denominator : Rat) = (numerator : Rat)

theorem denominator_dvd (value : Rat) (denominator : Int) (common : HasDenominator value denominator) :
    (value.den : Int) ∣ denominator := by
  by_cases zero : denominator = 0
  · simp only [zero, dvd_zero]
  · obtain ⟨numerator, equality⟩ := common
    have nonzero : (denominator : Rat) ≠ 0 := by exact_mod_cast zero
    have fraction : value = (numerator : Rat) / (denominator : Rat) := (eq_div_iff nonzero).mpr equality
    rw [fraction, Rat.intCast_div_eq_divInt]
    exact Rat.den_dvd numerator denominator

theorem denominator_bound (value : Rat) (denominator : Int) (positive : 0 < denominator)
    (common : HasDenominator value denominator) : (value.den : Int) ≤ denominator := by
  exact Int.le_of_dvd positive (denominator_dvd value denominator common)

theorem numerator_bound (value : Rat) (denominator : Int) (positive : 0 < denominator)
    (common : HasDenominator value denominator) (bound : Rat) (nonnegative : 0 ≤ bound)
    (bounded : |value| ≤ bound) : (|value.num| : Rat) ≤ bound * (denominator : Rat) := by
  have denBound : (value.den : Rat) ≤ (denominator : Rat) := by
    exact_mod_cast denominator_bound value denominator positive common
  calc
    (|value.num| : Rat) = |value| * (value.den : Rat) := by
      rw [← Rat.mul_den_eq_num, abs_mul,
        abs_of_nonneg (show (0 : Rat) ≤ (value.den : Rat) from Nat.cast_nonneg value.den)]
    _ ≤ _ := mul_le_mul bounded denBound (Nat.cast_nonneg _) nonnegative

theorem binary_representation_bound (value : Rat) (denominator : Int) (positive : 0 < denominator)
    (common : HasDenominator value denominator) (denExponent valueExponent : Nat)
    (denBound : denominator ≤ (2 : Int) ^ denExponent) (valueBound : |value| ≤ (2 : Rat) ^ valueExponent) :
    (value.den : Int) ≤ (2 : Int) ^ denExponent ∧ |value.num| ≤ (2 : Int) ^ (valueExponent + denExponent) := by
  constructor
  · exact le_trans (denominator_bound value denominator positive common) denBound
  · have castBound : (denominator : Rat) ≤ (2 : Rat) ^ denExponent := by exact_mod_cast denBound
    have numBound := numerator_bound value denominator positive common _ (by positivity) valueBound
    have scaled := mul_le_mul_of_nonneg_left castBound (by positivity : (0 : Rat) ≤ 2 ^ valueExponent)
    rw [← pow_add] at scaled
    exact_mod_cast le_trans numBound scaled

theorem integer_has_denominator (value denominator : Int) : HasDenominator (value : Rat) denominator := by
  exact ⟨value * denominator, by rw [Int.cast_mul]⟩

theorem add_same_denominator (first second : Rat) (denominator : Int)
    (firstCommon : HasDenominator first denominator) (secondCommon : HasDenominator second denominator) :
    HasDenominator (first + second) denominator := by
  obtain ⟨firstNum, firstEq⟩ := firstCommon
  obtain ⟨secondNum, secondEq⟩ := secondCommon
  refine ⟨firstNum + secondNum, ?_⟩
  rw [add_mul, firstEq, secondEq, Int.cast_add]

theorem sub_same_denominator (first second : Rat) (denominator : Int)
    (firstCommon : HasDenominator first denominator) (secondCommon : HasDenominator second denominator) :
    HasDenominator (first - second) denominator := by
  obtain ⟨firstNum, firstEq⟩ := firstCommon
  obtain ⟨secondNum, secondEq⟩ := secondCommon
  refine ⟨firstNum - secondNum, ?_⟩
  rw [sub_mul, firstEq, secondEq, Int.cast_sub]

theorem mul_denominators (first second : Rat) (firstDen secondDen : Int)
    (firstCommon : HasDenominator first firstDen) (secondCommon : HasDenominator second secondDen) :
    HasDenominator (first * second) (firstDen * secondDen) := by
  obtain ⟨firstNum, firstEq⟩ := firstCommon
  obtain ⟨secondNum, secondEq⟩ := secondCommon
  refine ⟨firstNum * secondNum, ?_⟩
  rw [Int.cast_mul, mul_mul_mul_comm, firstEq, secondEq, Int.cast_mul]

theorem sum_same_denominator {A : Type*} (indices : Finset A) (values : A → Rat) (denominator : Int)
    (common : ∀ i ∈ indices, HasDenominator (values i) denominator) :
    HasDenominator (∑ i ∈ indices, values i) denominator := by
  classical
  induction indices using Finset.induction_on with
  | empty => exact ⟨0, by simp⟩
  | @insert i indices notMem ih =>
    rw [Finset.sum_insert notMem]
    exact add_same_denominator _ _ denominator (common i (Finset.mem_insert_self _ _))
      (ih (fun j member => common j (Finset.mem_insert_of_mem member)))

end Cryptopals.RationalCommonDenominator
