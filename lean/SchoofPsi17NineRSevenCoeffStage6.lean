import SchoofPsi17NineRData

namespace Cryptopals.SchoofPsi17NineRSevenCoeffStage6

open Cryptopals.SchoofPsi17NineRData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofTorsionRing
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_18 : sevenTarget.coeff 18 = (denote sevenProduct).coeff 18 := by
  simp [sevenTarget, Polynomial.coeff_mul,
    Cryptopals.SchoofPsi7PublishedData.coefficients,
    quotient, sevenProduct, denote, castCoefficients]
  decide

theorem coeff_19 : sevenTarget.coeff 19 = (denote sevenProduct).coeff 19 := by
  simp [sevenTarget, Polynomial.coeff_mul,
    Cryptopals.SchoofPsi7PublishedData.coefficients,
    quotient, sevenProduct, denote, castCoefficients]
  decide

theorem coeff_20 : sevenTarget.coeff 20 = (denote sevenProduct).coeff 20 := by
  simp [sevenTarget, Polynomial.coeff_mul,
    Cryptopals.SchoofPsi7PublishedData.coefficients,
    quotient, sevenProduct, denote, castCoefficients]
  decide

end Cryptopals.SchoofPsi17NineRSevenCoeffStage6
