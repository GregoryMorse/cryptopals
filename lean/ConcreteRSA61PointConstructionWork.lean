import ConcreteRSA61OrderTwoPoint
import EuclideanWorkBound

set_option autoImplicit false
set_option Elab.async false

/-! C# Challenge 61 constructs the fixed order-two point twice. For x=178,
the integer cubic is zero, so both root implementations return in their
zero-input branch before any root search. Only the handwritten constructor
needs a bit-work price; the platform constructor is a checked reference. -/
namespace Cryptopals.ConcreteRSA61PointConstructionWork

open Cryptopals.EuclideanWorkBound

def field : Nat := 233970423115425145524320034830162017933

def zeroBranchPoint (x : Nat) : Option (Nat × Nat) :=
  let reduced := x % field
  let rhs : Int := (reduced : Int) ^ 3 - 95051 * reduced + 11279326
  if rhs = 0 then some (reduced, 0) else none

theorem fixed_zero_branch_point :
    zeroBranchPoint 178 = some (178, 0) := by
  decide +kernel

def manualZeroBranchCost : Nat :=
  divisionCharge 178 field +
    5 * (2 * 128 + 1) ^ 2 +
    divisionCharge 0 field + 10000

theorem manual_zero_branch_cost_le :
    manualZeroBranchCost ≤ 1000000 := by
  decide +kernel

end Cryptopals.ConcreteRSA61PointConstructionWork
