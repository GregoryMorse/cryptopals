import CurveArithmeticPowerModel

set_option autoImplicit false
set_option Elab.async false

/-! A linear source bound must be transported propositionally to the
degree-one majorant. Nat.pow_one is not definitional equality, so a
constructor must not ask conversion to unfold a symbolic radius. -/
namespace Cryptopals.CurveArithmeticLinearBridge

theorem of_linear (cost size coefficient : Nat)
    (bounded : cost ≤ coefficient*(size+1)) :
    CurveArithmeticPowerModel.Bounded cost size coefficient 1 := by
  simpa only [CurveArithmeticPowerModel.Bounded, CurveArithmeticPowerModel.price, pow_one] using bounded

end Cryptopals.CurveArithmeticLinearBridge
