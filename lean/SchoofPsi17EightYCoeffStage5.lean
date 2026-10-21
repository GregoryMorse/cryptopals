import SchoofPsi17EightYData

/-! Independently checked Y8 coefficients 15–17. -/
namespace Cryptopals.SchoofPsi17EightYCoeffStage5

open Cryptopals.SchoofPsi17EightYData
open Cryptopals.SchoofPsi17EightXData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofTorsionRing
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_15 : target.coeff 15 = (denote sourceY8).coeff 15 := by
  simp [target, Polynomial.coeff_sub, Polynomial.coeff_mul,
    Cryptopals.SchoofPsi17EightXData.m,
    Cryptopals.SchoofPsi17EightXData.x4Y4Sq,
    Cryptopals.SchoofPsi17EightXData.sourcePhi8,
    Cryptopals.SchoofPsi17EightXData.y4Sq,
    sourceY8, denote, castCoefficients]
  decide

theorem coeff_16 : target.coeff 16 = (denote sourceY8).coeff 16 := by
  simp [target, Polynomial.coeff_sub, Polynomial.coeff_mul,
    Cryptopals.SchoofPsi17EightXData.m,
    Cryptopals.SchoofPsi17EightXData.x4Y4Sq,
    Cryptopals.SchoofPsi17EightXData.sourcePhi8,
    Cryptopals.SchoofPsi17EightXData.y4Sq,
    sourceY8, denote, castCoefficients]
  decide

theorem coeff_17 : target.coeff 17 = (denote sourceY8).coeff 17 := by
  simp [target, Polynomial.coeff_sub, Polynomial.coeff_mul,
    Cryptopals.SchoofPsi17EightXData.m,
    Cryptopals.SchoofPsi17EightXData.x4Y4Sq,
    Cryptopals.SchoofPsi17EightXData.sourcePhi8,
    Cryptopals.SchoofPsi17EightXData.y4Sq,
    sourceY8, denote, castCoefficients]
  decide

end Cryptopals.SchoofPsi17EightYCoeffStage5
