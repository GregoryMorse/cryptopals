import ConcreteECDSA61WholeWork

set_option autoImplicit false
set_option Elab.async false

/-! ECDSA arithmetic shape for the shared successful Python/C# path of
Challenge61, which calls `solve` twice. Each solve performs 18 scalars,
four additions, and six scalar inversions. The fixture checks add two
scalars; the two final verifications add eight scalars, two additions and
two inversions. Python therefore uses 46 scalars, ten additions and
fourteen inversions. C# also probes an order-two point with five additional
scalar loops; point construction and factor-table guards are separate. -/
namespace Cryptopals.ConcreteChallenge61TopECDSAWork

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

private abbrev solveInverses : Nat :=
  wrapperCost nonce order + 4 * wrapperCost s order +
    wrapperCost coefficient order

def sharedTopCost
    (base : (curve ((-95051 : Int) : ZMod field) 11279326).Point) : Nat :=
  2 * fullCost field (-95051) 11279326 base
    secret u₁ u₂ inverseCoefficient chosen nonce order solveInverses +
  10 * scalarCap 128 128 + 2 * additionBudget 128 +
    2 * wrapperCost s order

theorem source_call_shape :
    2 * 18 + 10 = 46 ∧
    2 * 4 + 2 = 10 ∧
    2 * 6 + 2 = 14 ∧
    46 + 5 = 51 := by
  omega

theorem shared_top_cost_le
    (base : (curve ((-95051 : Int) : ZMod field) 11279326).Point) :
    sharedTopCost base ≤ 1400000000000 := by
  have solveWork :
      fullCost field (-95051) 11279326 base
        secret u₁ u₂ inverseCoefficient chosen nonce order solveInverses ≤
      532525712924 := by
    exact ConcreteECDSA61WholeWork.concrete_full_cost_le base
  have inverseWork := wrapper_cost_bound s order 128
    (by decide) (by decide) (by decide)
  have inverseNumeric : inverseBudget 128 = 102049197 := by
    decide +kernel
  rw [inverseNumeric] at inverseWork
  have numeric :
      2 * 532525712924 + 10 * scalarCap 128 128 +
        2 * additionBudget 128 + 2 * 102049197 ≤
        1400000000000 := by
    decide +kernel
  unfold sharedTopCost
  omega

def csharpScalarProbeCost : Nat := 5 * scalarCap 128 128

theorem csharp_ecdsa_core_le
    (base : (curve ((-95051 : Int) : ZMod field) 11279326).Point) :
    sharedTopCost base + csharpScalarProbeCost ≤ 1600000000000 := by
  have shared := shared_top_cost_le base
  have numeric : csharpScalarProbeCost ≤ 200000000000 := by
    decide +kernel
  omega

end Cryptopals.ConcreteChallenge61TopECDSAWork
