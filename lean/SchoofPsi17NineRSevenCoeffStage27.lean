import SchoofPsi17NineRData

namespace Cryptopals.SchoofPsi17NineRSevenCoeffStage27

open Cryptopals.SchoofPsi17NineRData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofTorsionRing
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_81 : sevenTarget.coeff 81 = (denote sevenProduct).coeff 81 := by
  simp [sevenTarget, Polynomial.coeff_mul,
    Cryptopals.SchoofPsi7PublishedData.coefficients,
    quotient, sevenProduct, denote, castCoefficients]
  decide

theorem coeff_82 : sevenTarget.coeff 82 = (denote sevenProduct).coeff 82 := by
  simp [sevenTarget, Polynomial.coeff_mul,
    Cryptopals.SchoofPsi7PublishedData.coefficients,
    quotient, sevenProduct, denote, castCoefficients]
  decide

theorem coeff_83 : sevenTarget.coeff 83 = (denote sevenProduct).coeff 83 := by
  simp [sevenTarget, Polynomial.coeff_mul,
    Cryptopals.SchoofPsi7PublishedData.coefficients,
    quotient, sevenProduct, denote, castCoefficients]
  decide

end Cryptopals.SchoofPsi17NineRSevenCoeffStage27
