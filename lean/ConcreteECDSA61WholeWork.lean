import ECDSA61WholeCurveWork
import ConcreteECDSA61InverseWork
import ConcreteDuplicateECDSA61

set_option autoImplicit false
set_option Elab.async false

/-! A complete scalar/addition/inverse arithmetic-core budget for the
fixed ECDSA construction and its repeated validations. Source dispatch,
point-membership guards and unrelated hash/RSA costs are separate. -/
namespace Cryptopals.ConcreteECDSA61WholeWork

open Cryptopals.ConcreteCurve
open Cryptopals.ConcreteDuplicateECDSA61Arithmetic
open Cryptopals.AffinePointArithmetic
open Cryptopals.AffineArithmeticWork
open Cryptopals.ECDSA61ManualCurveWork
open Cryptopals.ECDSA61WholeCurveWork
open Cryptopals.EuclidInverseWork

private abbrev field : Nat := 233970423115425145524320034830162017933
private local instance : Fact (Nat.Prime field) :=
  ⟨Cryptopals.PrattField.published_field_prime_literal⟩

private abbrev manualInverseCost : Nat :=
  wrapperCost nonce order + 4 * wrapperCost s order +
    wrapperCost coefficient order

theorem concrete_full_cost_le
    (base : (curve ((-95051 : Int) : ZMod field) 11279326).Point) :
    fullCost field (-95051) 11279326 base
      secret u₁ u₂ inverseCoefficient chosen nonce order
      manualInverseCost ≤ 532525712924 := by
  have pointWork := full_cost_le field (-95051) 11279326
    base
    secret u₁ u₂ inverseCoefficient chosen nonce order manualInverseCost
    128 128 (by decide) (by decide) (by decide) (by decide)
    (by decide) (by decide) (by decide) (by decide) (by decide)
  have inverseWork := ConcreteECDSA61InverseWork.six_inverse_work_le
  have numeric :
      18 * scalarCap 128 128 + 4 * additionBudget 128 +
        612295182 = 532525712924 := by decide +kernel
  have inverseBound : manualInverseCost ≤ 612295182 := inverseWork
  have joined := pointWork.trans
    (Nat.add_le_add_left inverseBound
      (18 * scalarCap 128 128 + 4 * additionBudget 128))
  exact joined.trans_eq numeric

end Cryptopals.ConcreteECDSA61WholeWork
