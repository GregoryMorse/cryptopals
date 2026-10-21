import SchoofPsi17EightYData

/-! Independently checked Y8 coefficients 36–38. -/
namespace Cryptopals.SchoofPsi17EightYCoeffStage12

open Cryptopals.SchoofPsi17EightYData
open Cryptopals.SchoofPsi17EightXData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofTorsionRing
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_36 : target.coeff 36 = (denote sourceY8).coeff 36 := by
  simp [target, Polynomial.coeff_sub, Polynomial.coeff_mul,
    Cryptopals.SchoofPsi17EightXData.m,
    Cryptopals.SchoofPsi17EightXData.x4Y4Sq,
    Cryptopals.SchoofPsi17EightXData.sourcePhi8,
    Cryptopals.SchoofPsi17EightXData.y4Sq,
    sourceY8, denote, castCoefficients]
  decide

theorem coeff_37 : target.coeff 37 = (denote sourceY8).coeff 37 := by
  simp [target, Polynomial.coeff_sub, Polynomial.coeff_mul,
    Cryptopals.SchoofPsi17EightXData.m,
    Cryptopals.SchoofPsi17EightXData.x4Y4Sq,
    Cryptopals.SchoofPsi17EightXData.sourcePhi8,
    Cryptopals.SchoofPsi17EightXData.y4Sq,
    sourceY8, denote, castCoefficients]
  decide

theorem coeff_38 : target.coeff 38 = (denote sourceY8).coeff 38 := by
  simp [target, Polynomial.coeff_sub, Polynomial.coeff_mul,
    Cryptopals.SchoofPsi17EightXData.m,
    Cryptopals.SchoofPsi17EightXData.x4Y4Sq,
    Cryptopals.SchoofPsi17EightXData.sourcePhi8,
    Cryptopals.SchoofPsi17EightXData.y4Sq,
    sourceY8, denote, castCoefficients]
  decide

end Cryptopals.SchoofPsi17EightYCoeffStage12
