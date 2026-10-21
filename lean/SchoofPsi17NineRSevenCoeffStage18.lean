import SchoofPsi17NineRData

namespace Cryptopals.SchoofPsi17NineRSevenCoeffStage18

open Cryptopals.SchoofPsi17NineRData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofTorsionRing
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_54 : sevenTarget.coeff 54 = (denote sevenProduct).coeff 54 := by
  simp [sevenTarget, Polynomial.coeff_mul,
    Cryptopals.SchoofPsi7PublishedData.coefficients,
    quotient, sevenProduct, denote, castCoefficients]
  decide

theorem coeff_55 : sevenTarget.coeff 55 = (denote sevenProduct).coeff 55 := by
  simp [sevenTarget, Polynomial.coeff_mul,
    Cryptopals.SchoofPsi7PublishedData.coefficients,
    quotient, sevenProduct, denote, castCoefficients]
  decide

theorem coeff_56 : sevenTarget.coeff 56 = (denote sevenProduct).coeff 56 := by
  simp [sevenTarget, Polynomial.coeff_mul,
    Cryptopals.SchoofPsi7PublishedData.coefficients,
    quotient, sevenProduct, denote, castCoefficients]
  decide

end Cryptopals.SchoofPsi17NineRSevenCoeffStage18
