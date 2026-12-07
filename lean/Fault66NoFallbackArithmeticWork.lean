import Fault66FullWidthScanWorkJoin
import Fault66FinalPointWork
import AffineMembershipWork
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! An all-terminal-path arithmetic-core cap for the full-width variant
which disables the exponential offline suffix fallback. At exhaustion it
reports failure after the finite scan; on success it performs at most two
public-point comparisons. The arithmetic model overcharges the latter even
on exhaustion, and charges a point-membership guard per inspected x plus
one initial public-point guard. Host-language allocation, iteration and
exception-dispatch costs remain outside this mathematical model. -/
namespace Cryptopals.Fault66NoFallbackArithmeticWork

open Cryptopals.Fault66FullWidthScanWorkJoin
open Cryptopals.Fault66FinalPointWork

private abbrev Point :=
  (Cryptopals.AffinePointArithmetic.curve
    ((-95051 : Int) : ZMod Cryptopals.Fault66CurveAdditionWork.field)
    (11279326 : ZMod Cryptopals.Fault66CurveAdditionWork.field)).Point

def allPathWork (csharp : Bool) (coordinates prefixes : List Nat)
    (base : Point) (secret candidate0 candidate1 : Nat) : Nat :=
  scannedWork csharp coordinates prefixes +
  setupAndFinalCost base secret candidate0 candidate1 +
  (coordinates.length + 1) *
    Cryptopals.AffineMembershipWork.membershipBudget 128

def allPathBudget (csharp : Bool) : Nat :=
  scannedBudget csharp + setupAndFinalBudget +
    ((2 ^ 26 - 2) + 1) *
      Cryptopals.AffineMembershipWork.membershipBudget 128

theorem full_width_no_fallback_arithmetic_cap
    (csharp : Bool) (coordinates prefixes : List Nat)
    (base : Point) (secret candidate0 candidate1 : Nat)
    (coordinateBound : ∀ x ∈ coordinates,
      x < Cryptopals.Fault66PointLiftNonresidue.field)
    (prefixBound : ∀ known ∈ prefixes, 1 ≤ known ∧ known + 2 ≤ 125)
    (subsequenceCount : prefixes.length ≤ coordinates.length)
    (coordinateCount : coordinates.length ≤ 2 ^ 26 - 2)
    (secretSize : secret.size ≤ 125)
    (candidate0Size : candidate0.size ≤ 125)
    (candidate1Size : candidate1.size ≤ 125) :
    allPathWork csharp coordinates prefixes base secret candidate0 candidate1 ≤
      allPathBudget csharp := by
  have scan := full_width_candidate_scan_work csharp
    coordinates prefixes coordinateBound prefixBound
      subsequenceCount coordinateCount
  have final := setup_and_final_cost_le base secret candidate0 candidate1
    secretSize candidate0Size candidate1Size
  have guards := Nat.mul_le_mul_right
    (Cryptopals.AffineMembershipWork.membershipBudget 128)
      (Nat.add_le_add_right coordinateCount 1)
  unfold allPathWork allPathBudget
  omega

end Cryptopals.Fault66NoFallbackArithmeticWork
