import Fault66CurveAdditionWork
import AffineScalarWork
import AffineMembershipWork
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! Price one public-point construction and the two final candidate checks
on the challenge-66 curve through the manual binary-scalar route. The
current hosts use their shared reference scale route, so this is a
mathematical alternate-route budget pending adoption. -/
namespace Cryptopals.Fault66FinalPointWork

open Cryptopals.Fault66CurveAdditionWork
open Cryptopals.AffineScalarWork
open Cryptopals.AffineArithmeticWork

private abbrev Point :=
  (Cryptopals.AffinePointArithmetic.curve
    ((-95051 : Int) : ZMod field) (11279326 : ZMod field)).Point

def scalarCost (base : Point) (scalar : Nat) : Nat :=
  natural field (-95051) (11279326 : ZMod field) scalar 0 base

theorem scalar_cost_le (base : Point) (scalar : Nat)
    (size : scalar.size ≤ 125) :
    scalarCost base scalar ≤ naturalBudget 128 125 := by
  have ha : |(-95051 : Int)| ≤ field := by decide
  have initial := natural_bound field (-95051)
    (11279326 : ZMod field) 128 125 scalar
      field_below_128_bits ha size 0 base
  have scaled := Nat.mul_le_mul_right
    (2 * additionBudget 128 + 3 * (125 + 1) + 8) size
  unfold scalarCost
  calc
    _ ≤ scalar.size * (2 * additionBudget 128 + 3 * (125 + 1) + 8) + 1 :=
      initial
    _ ≤ 125 * (2 * additionBudget 128 + 3 * (125 + 1) + 8) + 1 :=
      Nat.add_le_add_right scaled 1
    _ = naturalBudget 128 125 := by unfold naturalBudget; ring

def setupAndFinalCost (base : Point)
    (secret candidate0 candidate1 : Nat) : Nat :=
  scalarCost base secret + scalarCost base candidate0 + scalarCost base candidate1 +
    2 * Cryptopals.AffineMembershipWork.comparisonBudget 128 + 1000

def setupAndFinalBudget : Nat :=
  3 * naturalBudget 128 125 +
    2 * Cryptopals.AffineMembershipWork.comparisonBudget 128 + 1000

theorem setup_and_final_cost_le (base : Point)
    (secret candidate0 candidate1 : Nat)
    (hs : secret.size ≤ 125)
    (hz : candidate0.size ≤ 125)
    (ho : candidate1.size ≤ 125) :
    setupAndFinalCost base secret candidate0 candidate1 ≤ setupAndFinalBudget := by
  have first := scalar_cost_le base secret hs
  have second := scalar_cost_le base candidate0 hz
  have third := scalar_cost_le base candidate1 ho
  unfold setupAndFinalCost setupAndFinalBudget
  omega

end Cryptopals.Fault66FinalPointWork
