import Fault66GeneratorCandidates
import Fault66FullWidthSourceCallBudget
import Fault66SHA256Work
import Fault66CurveAdditionWork
import Fault66FinalPointWork
import AffineMembershipWork
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! Arithmetic-core price for an incremental prime-order generator stream.
Each new candidate costs at most one manual affine addition. Every point
is valid and nonzero by `Fault66GeneratorCandidates`; there is no Tonelli
lift. The fault tests, setup and final checks retain their previously
audited prices. This route has not yet been adopted in Python/C#, and its
ideal-fault law remains a separate premise. -/
namespace Cryptopals.Fault66GeneratorScanWork

open Cryptopals.Fault66FullWidthSourceCallBudget
open Cryptopals.Fault66SHA256Work
open Cryptopals.Fault66FinalPointWork

private abbrev Point :=
  (Cryptopals.AffinePointArithmetic.curve
    ((-95051 : Int) : ZMod Cryptopals.Fault66CurveAdditionWork.field)
    (11279326 : ZMod Cryptopals.Fault66CurveAdditionWork.field)).Point

def scannedWork (inspected : Nat) (prefixes : List Nat) : Nat :=
  inspected * Cryptopals.AffineArithmeticWork.additionBudget 128 +
  scanHashes 125 prefixes * twoBlockHashPrice +
  scanAdds 125 prefixes *
    Cryptopals.AffineArithmeticWork.additionBudget 128

def scannedBudget : Nat :=
  (2 ^ 26 - 2) * Cryptopals.AffineArithmeticWork.additionBudget 128 +
  887387166268655200 + 3823470355019132636

theorem full_width_generator_scan_work (inspected : Nat)
    (prefixes : List Nat)
    (within : inspected ≤ 2 ^ 26 - 2)
    (valid : ∀ known ∈ prefixes, 1 ≤ known ∧ known + 2 ≤ 125)
    (candidateCount : prefixes.length ≤ inspected) :
    scannedWork inspected prefixes ≤ scannedBudget := by
  have size : prefixes.length ≤ 2 ^ 26 - 2 := candidateCount.trans within
  have generation := Nat.mul_le_mul_right
    (Cryptopals.AffineArithmeticWork.additionBudget 128) within
  have hashing := full_width_scan_hash_bit_work prefixes valid size
  have additions :=
    Cryptopals.Fault66CurveAdditionWork.full_width_scan_addition_numeric_ceiling
      prefixes valid size
  unfold scannedWork scannedBudget
  omega

def allPathWork (inspected : Nat) (prefixes : List Nat)
    (base : Point) (secret candidate0 candidate1 : Nat) : Nat :=
  scannedWork inspected prefixes +
  setupAndFinalCost base secret candidate0 candidate1 +
  (inspected + 1) * Cryptopals.AffineMembershipWork.membershipBudget 128

def allPathBudget : Nat :=
  scannedBudget + setupAndFinalBudget +
  ((2 ^ 26 - 2) + 1) * Cryptopals.AffineMembershipWork.membershipBudget 128

theorem full_width_generator_all_path_arithmetic_cap
    (inspected : Nat) (prefixes : List Nat)
    (base : Point) (secret candidate0 candidate1 : Nat)
    (within : inspected ≤ 2 ^ 26 - 2)
    (valid : ∀ known ∈ prefixes, 1 ≤ known ∧ known + 2 ≤ 125)
    (candidateCount : prefixes.length ≤ inspected)
    (secretSize : secret.size ≤ 125)
    (candidate0Size : candidate0.size ≤ 125)
    (candidate1Size : candidate1.size ≤ 125) :
    allPathWork inspected prefixes base secret candidate0 candidate1 ≤
      allPathBudget := by
  have scan := full_width_generator_scan_work inspected prefixes
    within valid candidateCount
  have final := setup_and_final_cost_le base secret candidate0 candidate1
    secretSize candidate0Size candidate1Size
  have guards := Nat.mul_le_mul_right
    (Cryptopals.AffineMembershipWork.membershipBudget 128)
      (Nat.add_le_add_right within 1)
  unfold allPathWork allPathBudget
  omega

end Cryptopals.Fault66GeneratorScanWork
