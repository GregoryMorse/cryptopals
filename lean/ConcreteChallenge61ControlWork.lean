import ConcreteChallenge61TopECDSAWork

set_option autoImplicit false
set_option Elab.async false

/-! Conservative fixed-control allowance outside the separately counted
SHA-1, scalar loops, RSA powers, factor screens, BSGS, CRT and inverses.
The host call inventory has 51 C# scalar calls, ten external affine additions
and ten verifications. Internal scalar additions disable validation; an
external addition can validate three points and each verification can test
two points. The resulting 101 membership tests fit in 128 slots.

The remaining 1000 scalar-operation slots cover fixed-size dispatch,
record/fixture comparisons, additions, products and branch tests. This is
an auditable source-operation allowance, not a measured runtime bound. -/
namespace Cryptopals.ConcreteChallenge61ControlWork

def membershipPrice : Nat :=
  8 * (2 * 512 + 1) ^ 2 + (512 + 128 + 1) ^ 2 + 10000

def scalarAdminPrice : Nat := (2 * 512 + 1) ^ 2

def controlCost : Nat :=
  128 * membershipPrice + 1000 * scalarAdminPrice

theorem source_membership_slots :
    51 + 3 * 10 + 2 * 10 = 101 ∧ 101 ≤ 128 := by
  omega

theorem membership_price_le : membershipPrice ≤ 9000000 := by
  decide

theorem control_cost_le : controlCost ≤ 3000000000 := by
  decide

end Cryptopals.ConcreteChallenge61ControlWork
