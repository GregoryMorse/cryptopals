import SchoofPsi17EightYData

/-! Independently checked Y8 coefficients 90–92. -/
namespace Cryptopals.SchoofPsi17EightYCoeffStage30

open Cryptopals.SchoofPsi17EightYData
open Cryptopals.SchoofPsi17EightXData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofTorsionRing
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_90 : target.coeff 90 = (denote sourceY8).coeff 90 := by
  simp [target, Polynomial.coeff_sub, Polynomial.coeff_mul,
    Cryptopals.SchoofPsi17EightXData.m,
    Cryptopals.SchoofPsi17EightXData.x4Y4Sq,
    Cryptopals.SchoofPsi17EightXData.sourcePhi8,
    Cryptopals.SchoofPsi17EightXData.y4Sq,
    sourceY8, denote, castCoefficients]
  decide

theorem coeff_91 : target.coeff 91 = (denote sourceY8).coeff 91 := by
  simp [target, Polynomial.coeff_sub, Polynomial.coeff_mul,
    Cryptopals.SchoofPsi17EightXData.m,
    Cryptopals.SchoofPsi17EightXData.x4Y4Sq,
    Cryptopals.SchoofPsi17EightXData.sourcePhi8,
    Cryptopals.SchoofPsi17EightXData.y4Sq,
    sourceY8, denote, castCoefficients]
  decide

theorem coeff_92 : target.coeff 92 = (denote sourceY8).coeff 92 := by
  simp [target, Polynomial.coeff_sub, Polynomial.coeff_mul,
    Cryptopals.SchoofPsi17EightXData.m,
    Cryptopals.SchoofPsi17EightXData.x4Y4Sq,
    Cryptopals.SchoofPsi17EightXData.sourcePhi8,
    Cryptopals.SchoofPsi17EightXData.y4Sq,
    sourceY8, denote, castCoefficients]
  decide

end Cryptopals.SchoofPsi17EightYCoeffStage30
