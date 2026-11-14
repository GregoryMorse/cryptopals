import CurveArithmeticPolynomialModel
import CurveResiduePolynomialPrices
import SEAFieldPowerWork

set_option autoImplicit false
set_option Elab.async false

/-! Binary modular powering in the same elementary model. The parameter
is exponent bit length for scalar and polynomial powering; the full
integer exponent is never silently charged as a constant. -/
namespace Cryptopals.CurveArithmeticPowerPrimitives

theorem scalar_unit_bound (p size : Nat) (field : p.size ≤ size) :
    SEAFieldPowerWork.unitBudget p ≤ 17*(size+1)^2 := by
  have bound : SEAFieldPowerWork.unitBudget p ≤ (2*size+1)^2+(3*size+1)^2+4 := by
    unfold SEAFieldPowerWork.unitBudget
    gcongr
  nlinarith

theorem scalar_preparation_bound (p input exponent size : Nat) (field : p.size ≤ size)
    (raw : input ≤ size) (power : exponent ≤ size) :
    SEAFieldPowerWork.prepareBudget p input exponent ≤ 69*(size+1)^2 := by
  have normalized := CurveArithmeticScalarModel.normalization_bound p input size field raw
  have bound : SEAFieldPowerWork.prepareBudget p input exponent ≤
      (size+1)^2+(size+1)^2+(size+2)^2+53*(size+1)^2+10 := by
    unfold SEAFieldPowerWork.prepareBudget
    gcongr
  nlinarith

theorem scalar_power_bound (p input exponent size : Nat) (field : p.size ≤ size)
    (raw : input ≤ size) (power : exponent ≤ size) :
    SEAFieldPowerWork.budget p input exponent ≤ 125*(size+1)^3 := by
  have unit := scalar_unit_bound p size field
  have preparation := scalar_preparation_bound p input exponent size field raw power
  have control := CurveArithmeticPolynomialModel.binary_control_bound exponent size power
  have bound : SEAFieldPowerWork.budget p input exponent ≤
      size*(2*(17*(size+1)^2)+21*(size+1)^2)+1+69*(size+1)^2 := by
    unfold SEAFieldPowerWork.budget
    gcongr
  nlinarith [Nat.zero_le (size^3)]

theorem polynomial_product_bound (bits width size : Nat) (field : bits ≤ size) (length : width ≤ size) :
    CurveResiduePolynomialPrices.productPrice bits width ≤ 34000*(size+1)^4 := by
  have multiplied := CurveArithmeticPolynomialModel.multiplication_bound bits width size field length
  have divided := CurveArithmeticPolynomialModel.division_bound bits bits (2*width) (2*size)
    (by omega) (by omega) (by omega)
  have enlarged : (2*size+1)^4 ≤ 16*(size+1)^4 := by
    calc
      (2*size+1)^4 ≤ (2*(size+1))^4 := Nat.pow_le_pow_left (by omega) 4
      _ = 16*(size+1)^4 := by rw [mul_pow]; norm_num
  unfold CurveResiduePolynomialPrices.productPrice
  nlinarith [Nat.zero_le (size^4)]

theorem polynomial_power_bound (bits width exponent size : Nat) (field : bits ≤ size)
    (length : width ≤ size) (power : exponent ≤ size) :
    CurveResiduePolynomialPrices.powerPrice bits width exponent ≤ 69000*(size+1)^5 := by
  have product := polynomial_product_bound bits width size field length
  have control := CurveArithmeticPolynomialModel.binary_control_bound exponent size power
  have bound : CurveResiduePolynomialPrices.powerPrice bits width exponent ≤
      size*(2*(34000*(size+1)^4)+21*(size+1)^2)+(size+1)^2+3 := by
    unfold CurveResiduePolynomialPrices.powerPrice
    gcongr
  nlinarith [Nat.zero_le (size^5),Nat.zero_le (size^4)]

theorem scalar_actual_cost (host : Bool) (p size exponent : Nat) (base : Int) (positive : 0 < p)
    (field : p.size ≤ size) (raw : base.natAbs.size ≤ size) (power : exponent.size ≤ size) :
    (SEAFieldPowerWork.compute host p base exponent).cost ≤ 125*(size+1)^3 :=
  (SEAFieldPowerWork.complete_cost host p size size exponent positive base raw power).trans
    (scalar_power_bound p size size size field (Nat.le_refl _) (Nat.le_refl _))

end Cryptopals.CurveArithmeticPowerPrimitives
