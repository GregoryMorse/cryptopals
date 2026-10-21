import SchoofPsi17EightYData

/-! Independently checked Y8 coefficients 87–89. -/
namespace Cryptopals.SchoofPsi17EightYCoeffStage29

open Cryptopals.SchoofPsi17EightYData
open Cryptopals.SchoofPsi17EightXData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofTorsionRing
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_87 : target.coeff 87 = (denote sourceY8).coeff 87 := by
  simp [target, Polynomial.coeff_sub, Polynomial.coeff_mul,
    Cryptopals.SchoofPsi17EightXData.m,
    Cryptopals.SchoofPsi17EightXData.x4Y4Sq,
    Cryptopals.SchoofPsi17EightXData.sourcePhi8,
    Cryptopals.SchoofPsi17EightXData.y4Sq,
    sourceY8, denote, castCoefficients]
  decide

theorem coeff_88 : target.coeff 88 = (denote sourceY8).coeff 88 := by
  simp [target, Polynomial.coeff_sub, Polynomial.coeff_mul,
    Cryptopals.SchoofPsi17EightXData.m,
    Cryptopals.SchoofPsi17EightXData.x4Y4Sq,
    Cryptopals.SchoofPsi17EightXData.sourcePhi8,
    Cryptopals.SchoofPsi17EightXData.y4Sq,
    sourceY8, denote, castCoefficients]
  decide

theorem coeff_89 : target.coeff 89 = (denote sourceY8).coeff 89 := by
  simp [target, Polynomial.coeff_sub, Polynomial.coeff_mul,
    Cryptopals.SchoofPsi17EightXData.m,
    Cryptopals.SchoofPsi17EightXData.x4Y4Sq,
    Cryptopals.SchoofPsi17EightXData.sourcePhi8,
    Cryptopals.SchoofPsi17EightXData.y4Sq,
    sourceY8, denote, castCoefficients]
  decide

end Cryptopals.SchoofPsi17EightYCoeffStage29
