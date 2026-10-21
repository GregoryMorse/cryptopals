import SchoofPsi17NineRData

namespace Cryptopals.SchoofPsi17NineRSevenCoeffStage28

open Cryptopals.SchoofPsi17NineRData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofTorsionRing
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_84 : sevenTarget.coeff 84 = (denote sevenProduct).coeff 84 := by
  simp [sevenTarget, Polynomial.coeff_mul,
    Cryptopals.SchoofPsi7PublishedData.coefficients,
    quotient, sevenProduct, denote, castCoefficients]
  decide

theorem coeff_85 : sevenTarget.coeff 85 = (denote sevenProduct).coeff 85 := by
  simp [sevenTarget, Polynomial.coeff_mul,
    Cryptopals.SchoofPsi7PublishedData.coefficients,
    quotient, sevenProduct, denote, castCoefficients]
  decide

theorem coeff_86 : sevenTarget.coeff 86 = (denote sevenProduct).coeff 86 := by
  simp [sevenTarget, Polynomial.coeff_mul,
    Cryptopals.SchoofPsi7PublishedData.coefficients,
    quotient, sevenProduct, denote, castCoefficients]
  decide

end Cryptopals.SchoofPsi17NineRSevenCoeffStage28
