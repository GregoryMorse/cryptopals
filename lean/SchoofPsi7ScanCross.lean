import SchoofPsi7ScanData
import SchoofIntegerCertificate

/-! Kernel checks of the two projective coordinate cross-products for the
    proposed published-curve trace-four scan. The projective coordinates
    remain untrusted data until their construction from Frobenius and the
    group law is checked separately. -/
namespace Cryptopals.SchoofPsi7ScanCross

open Cryptopals.SchoofPsi7ScanData
open Cryptopals.SchoofTorsionRing

private abbrev field : ℕ := 233970423115425145524320034830162017933

private def cubic : List ℤ := [11279326, -95051, 0, 1]

private def mul (left right : Pair (List ℤ)) : Pair (List ℤ) :=
  Cryptopals.SchoofIntegerCertificate.pythonIntegerPairMul
    field Cryptopals.SchoofPsi7PowerCompute.initial 7
    Cryptopals.SchoofPsi7PowerCompute.inverseLead cubic left right

theorem first_x_matches_checked_ladder :
    firstX = Cryptopals.SchoofPsi7XStage22.value2 := by decide

theorem first_yratio_matches_checked_ladder :
    firstYRatio = Cryptopals.SchoofPsi7YRatioStage21.value8 := by decide

theorem second_x_matches_checked_ladder :
    secondX = Cryptopals.SchoofPsi7XSquareStage22.value2 := by decide

theorem second_yratio_matches_checked_ladders :
    Cryptopals.SchoofPsi7PowerCompute.mulMod
      Cryptopals.SchoofPsi7YRatioStage21.value8
      Cryptopals.SchoofPsi7YConjugateStage22.value2 =
        secondYRatio := by decide +kernel

theorem target_z_squared :
    mul targetZ targetZ = targetZSquared := by
  apply Pair.ext <;> decide +kernel

theorem candidate_z_squared :
    mul candidateZ candidateZ = candidateZSquared := by
  apply Pair.ext <;> decide +kernel

theorem target_z_cubed :
    mul targetZ targetZSquared = targetZCubed := by
  apply Pair.ext <;> decide +kernel

theorem candidate_z_cubed :
    mul candidateZ candidateZSquared = candidateZCubed := by
  apply Pair.ext <;> decide +kernel

theorem x_left_product :
    mul targetX candidateZSquared = xLeft := by
  apply Pair.ext <;> decide +kernel

theorem x_right_product :
    mul candidateX targetZSquared = xRight := by
  apply Pair.ext <;> decide +kernel

theorem y_left_product :
    mul targetY candidateZCubed = yLeft := by
  apply Pair.ext <;> decide +kernel

theorem y_right_product :
    mul candidateY targetZCubed = yRight := by
  apply Pair.ext <;> decide +kernel

/-- The proposed target and candidate have identical projective x/y
    cross-products in the entire seventh-division quotient ring. -/
theorem projective_cross_products :
    xLeft = xRight ∧ yLeft = yRight := by
  constructor <;> apply Pair.ext <;> decide

end Cryptopals.SchoofPsi7ScanCross
