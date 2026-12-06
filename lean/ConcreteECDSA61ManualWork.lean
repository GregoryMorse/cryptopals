import ECDSA61ManualCurveWork
import ConcreteDuplicateECDSA61

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 10000

/-! Concrete seven-scalar, two-addition cost for the certified Challenge 61
curve route. The coefficient, signature, and primality certificates are
separate dependencies; the price covers the manual point arithmetic. -/
namespace Cryptopals.ConcreteECDSA61ManualWork

open ConcreteCurve
open ConcreteDuplicateECDSA61Arithmetic
open Cryptopals.AffineArithmeticWork
open Cryptopals.ECDSA61ManualCurveWork

private abbrev field : Nat := 233970423115425145524320034830162017933
private local instance : Fact (Nat.Prime field) :=
  ⟨Cryptopals.PrattField.published_field_prime_literal⟩

theorem concrete_route_cost_le :
    routeCost field (-95051) 11279326 (AffineScalarWork.publishedPoint challenge60BasePoint)
      secret u₁ u₂ inverseCoefficient chosen <= routeBudget 128 128 := by
  exact route_cost_le field (-95051) 11279326 (AffineScalarWork.publishedPoint challenge60BasePoint)
    secret u₁ u₂ inverseCoefficient chosen 128 128
    (by decide) (by decide) (by decide) (by decide)
    (by decide) (by decide) (by decide)

theorem concrete_route_work_le :
    routeCost field (-95051) 11279326 (AffineScalarWork.publishedPoint challenge60BasePoint)
      secret u₁ u₂ inverseCoefficient chosen <= 206906476805 := by
  have work := concrete_route_cost_le
  have numeric : routeBudget 128 128 = 206906476805 := by
    decide +kernel
  exact work.trans_eq numeric

end Cryptopals.ConcreteECDSA61ManualWork
