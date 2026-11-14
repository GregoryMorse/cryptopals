import CurveArithmeticPowerModel
import Mathlib.Logic.Function.Basic

set_option autoImplicit false
set_option Elab.async false

/-! A static register update retains an envelope shared by its old
queried value and its written value, for every pair of register indices.
No executed intermediate value supplies either bound. -/
namespace Cryptopals.CurveArithmeticRegisterModel

theorem update_bound (registers : Nat → Nat) (write value read size coefficient degree : Nat)
    (written : CurveArithmeticPowerModel.Bounded value size coefficient degree)
    (previous : CurveArithmeticPowerModel.Bounded (registers read) size coefficient degree) :
    CurveArithmeticPowerModel.Bounded (Function.update registers write value read) size coefficient degree := by
  rw [Function.update_apply]
  split <;> assumption

end Cryptopals.CurveArithmeticRegisterModel
