import SchoofPsi17NineRData

namespace Cryptopals.SchoofPsi17NineRSevenCoeffStage5

open Cryptopals.SchoofPsi17NineRData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofTorsionRing
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_15 : sevenTarget.coeff 15 = (denote sevenProduct).coeff 15 := by
  simp [sevenTarget, Polynomial.coeff_mul,
    Cryptopals.SchoofPsi7PublishedData.coefficients,
    quotient, sevenProduct, denote, castCoefficients]
  decide

theorem coeff_16 : sevenTarget.coeff 16 = (denote sevenProduct).coeff 16 := by
  simp [sevenTarget, Polynomial.coeff_mul,
    Cryptopals.SchoofPsi7PublishedData.coefficients,
    quotient, sevenProduct, denote, castCoefficients]
  decide

theorem coeff_17 : sevenTarget.coeff 17 = (denote sevenProduct).coeff 17 := by
  simp [sevenTarget, Polynomial.coeff_mul,
    Cryptopals.SchoofPsi7PublishedData.coefficients,
    quotient, sevenProduct, denote, castCoefficients]
  decide

end Cryptopals.SchoofPsi17NineRSevenCoeffStage5
