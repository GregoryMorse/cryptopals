import Fault66PointLiftWork
import Fault66SHA256Work
import Fault66CurveAdditionWork
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! Join the complete candidate-scan arithmetic subtotal for the manual
mathematical route. `coordinates` contains every x inspected, while
`prefixes` contains only x values that lifted to candidate curve points.
Each source loop consumes one x monotonically, hence the latter list is no
longer. This intentionally omits the final public-point checks and any
offline completion after exhaustion. -/
namespace Cryptopals.Fault66FullWidthScanWorkJoin

open Cryptopals.Fault66PointLiftWork
open Cryptopals.Fault66FullWidthSourceCallBudget
open Cryptopals.Fault66SHA256Work

def scannedWork (csharp : Bool) (coordinates prefixes : List Nat) : Nat :=
  scanPointLiftCost csharp coordinates +
  scanHashes 125 prefixes * twoBlockHashPrice +
  scanAdds 125 prefixes * Cryptopals.AffineArithmeticWork.additionBudget 128

def scannedBudget (csharp : Bool) : Nat :=
  (2 ^ 26 - 2) * pointLiftBudget csharp +
  887387166268655200 + 3823470355019132636

theorem full_width_candidate_scan_work (csharp : Bool)
    (coordinates prefixes : List Nat)
    (coordinateBound : ∀ x ∈ coordinates,
      x < Cryptopals.Fault66PointLiftNonresidue.field)
    (prefixBound : ∀ known ∈ prefixes, 1 ≤ known ∧ known + 2 ≤ 125)
    (subsequenceCount : prefixes.length ≤ coordinates.length)
    (coordinateCount : coordinates.length ≤ 2 ^ 26 - 2) :
    scannedWork csharp coordinates prefixes ≤ scannedBudget csharp := by
  have candidateCount : prefixes.length ≤ 2 ^ 26 - 2 :=
    subsequenceCount.trans coordinateCount
  have pointWork := full_width_point_lift_scan_cost csharp
    coordinates coordinateBound coordinateCount
  have hashWork := full_width_scan_hash_bit_work
    prefixes prefixBound candidateCount
  have additionWork :=
    Cryptopals.Fault66CurveAdditionWork.full_width_scan_addition_numeric_ceiling
      prefixes prefixBound candidateCount
  unfold scannedWork scannedBudget
  omega

end Cryptopals.Fault66FullWidthScanWorkJoin
