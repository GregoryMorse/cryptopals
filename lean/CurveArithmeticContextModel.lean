import CurveArithmeticScalarModel
import CurveArithmeticSeriesModel
import CurveArithmeticElkiesControls
import SEASeriesContextValidation

set_option autoImplicit false
set_option Elab.async false

/-! Actual context and raw-integer producers consumed by static prices.
Both integer/modular coefficient modes and rejected signed moduli are
covered. An unreduced power retains its numeric exponent, not just its
bit length. No report or arbitrary callback fee is assumed small. -/
namespace Cryptopals.CurveArithmeticContextModel

open CurveArithmeticPowerModel

theorem schoolbook_charge_bound (left right : Int) (size : Nat)
    (first : left.natAbs.size ≤ size) (second : right.natAbs.size ≤ size) :
    SchoofSchoolbookWork.charge left right ≤ 4*(size+1)^2 := by
  rw [← CurveArithmeticScalarModel.common_charge]
  exact CurveArithmeticScalarModel.charge_bound left right size first second

theorem series_reduction_budget (context : SEASeriesReductionWork.Context) (input size : Nat)
    (modulus : SEASeriesPowerSchedule.modulusBits context ≤ size) (width : input ≤ size) :
    SEASeriesReductionWork.budget context input ≤ 111*(size+1)^2 :=
  (CurveGeneratorSeriesPrices.reduction_bound context size input size modulus width).trans
    (CurveArithmeticSeriesModel.reduction_bound size size size (Nat.le_refl _) (Nat.le_refl _))

theorem series_reduction_cost (context : SEASeriesReductionWork.Context) (value : Int) (size : Nat)
    (modulus : SEASeriesPowerSchedule.modulusBits context ≤ size) (width : value.natAbs.size ≤ size) :
    SEASeriesReductionWork.cost context value ≤ 111*(size+1)^2 :=
  (SEASeriesReductionWork.complete_cost context value size width).trans
    (series_reduction_budget context size size modulus (Nat.le_refl _))

theorem context_validation_budget (input size : Nat) (width : input ≤ size) :
    SEASeriesContextValidation.budget input ≤ 28*(size+1)^2 := by
  have bound : SEASeriesContextValidation.budget input ≤ (2*(size+2)+1)^2+3 := by
    unfold SEASeriesContextValidation.budget
    gcongr
  nlinarith

theorem context_validation_cost (raw : Option Int) (size : Nat)
    (width : ∀ value, raw = some value → value.natAbs.size ≤ size) :
    SEASeriesContextValidation.cost raw ≤ 28*(size+1)^2 :=
  (SEASeriesContextValidation.complete_cost raw size width).trans
    (context_validation_budget size size (Nat.le_refl _))

theorem raw_power_budget (bits exponent size : Nat) (width : bits ≤ size) (count : exponent ≤ size) :
    SEARawIntegerPowerWork.budget bits exponent ≤ 83*(size+1)^5 := by
  have rounds : Bounded (SEARawIntegerPowerWork.roundBudget bits exponent) size 82 4 :=
    CurveArithmeticElkiesControls.raw_integer_power_round_budget_bound bits exponent size width count
  have repeated := multiply exponent (SEARawIntegerPowerWork.roundBudget bits exponent)
    size 1 82 1 4 (count.trans (size_bound size)) rounds
  exact add 1 (exponent*SEARawIntegerPowerWork.roundBudget bits exponent)
    size 1 82 0 5 (constant_bound size 1) repeated

theorem raw_power_cost (value : Int) (bits exponent size : Nat)
    (input : value.natAbs.size ≤ bits) (width : bits ≤ size) (count : exponent ≤ size) :
    (SEARawIntegerPowerWork.compute value exponent).work ≤ 83*(size+1)^5 :=
  (SEARawIntegerPowerWork.complete_cost value bits exponent input).trans
    (raw_power_budget bits exponent size width count)

theorem raw_power_height (value : Int) (bits exponent size : Nat)
    (input : value.natAbs.size ≤ bits) (width : bits ≤ size) (count : exponent ≤ size) :
    (SEARawIntegerPowerWork.compute value exponent).value.natAbs.size ≤ 2*(size+1)^2 := by
  have product := multiply exponent bits size 1 1 1 1
    (count.trans (size_bound size)) (width.trans (size_bound size))
  have height : Bounded (SEARawIntegerPowerWork.height bits exponent) size 2 2 :=
    add (exponent*bits) 1 size 1 1 2 0 product (constant_bound size 1)
  exact (SEARawIntegerPowerWork.output_height value bits exponent input).trans height

theorem doubled_bit_width (value : Nat) : (2*value).size ≤ value.size+1 := by
  apply Nat.size_le.mpr
  have original := Nat.lt_size_self value
  rw [pow_succ]
  omega

theorem nested_count_bit_width (value size : Nat) (within : value ≤ size) :
    value.size.size ≤ size :=
  (CurveArithmeticPolynomialModel.size_le_value value.size).trans
    ((CurveArithmeticPolynomialModel.size_le_value value).trans within)

end Cryptopals.CurveArithmeticContextModel
