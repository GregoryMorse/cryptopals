import SchoofPsi17EightYData

/-! Independently checked Y8 coefficients 27–29. -/
namespace Cryptopals.SchoofPsi17EightYCoeffStage9

open Cryptopals.SchoofPsi17EightYData
open Cryptopals.SchoofPsi17EightXData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofTorsionRing
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_27 : target.coeff 27 = (denote sourceY8).coeff 27 := by
  simp [target, Polynomial.coeff_sub, Polynomial.coeff_mul,
    Cryptopals.SchoofPsi17EightXData.m,
    Cryptopals.SchoofPsi17EightXData.x4Y4Sq,
    Cryptopals.SchoofPsi17EightXData.sourcePhi8,
    Cryptopals.SchoofPsi17EightXData.y4Sq,
    sourceY8, denote, castCoefficients]
  decide

theorem coeff_28 : target.coeff 28 = (denote sourceY8).coeff 28 := by
  simp [target, Polynomial.coeff_sub, Polynomial.coeff_mul,
    Cryptopals.SchoofPsi17EightXData.m,
    Cryptopals.SchoofPsi17EightXData.x4Y4Sq,
    Cryptopals.SchoofPsi17EightXData.sourcePhi8,
    Cryptopals.SchoofPsi17EightXData.y4Sq,
    sourceY8, denote, castCoefficients]
  decide

theorem coeff_29 : target.coeff 29 = (denote sourceY8).coeff 29 := by
  simp [target, Polynomial.coeff_sub, Polynomial.coeff_mul,
    Cryptopals.SchoofPsi17EightXData.m,
    Cryptopals.SchoofPsi17EightXData.x4Y4Sq,
    Cryptopals.SchoofPsi17EightXData.sourcePhi8,
    Cryptopals.SchoofPsi17EightXData.y4Sq,
    sourceY8, denote, castCoefficients]
  decide

end Cryptopals.SchoofPsi17EightYCoeffStage9
