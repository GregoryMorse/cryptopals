import SchoofPsi17NineProductsData

namespace Cryptopals.SchoofPsi17NineProductsCoeffStage36

open Cryptopals.SchoofPsi17NineProductsData
open Cryptopals.SchoofPsi17NineRData (quotient)
open Cryptopals.SchoofPsi17EightXData (psi8SqPsi2)
open Cryptopals.SchoofPsi17ClassicalData (nineSquare)
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofTorsionRing
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem q_108 : qTarget.coeff 108 = (denote qSquare).coeff 108 := by
  simp [qTarget, Polynomial.coeff_mul, quotient, qSquare,
    denote, castCoefficients]
  decide

theorem factor_108 : factorTarget.coeff 108 = (denote factorProduct).coeff 108 := by
  simp [factorTarget, Polynomial.coeff_mul, psi8SqPsi2,
    nineSquare, factorProduct, denote, castCoefficients]
  decide

theorem q_109 : qTarget.coeff 109 = (denote qSquare).coeff 109 := by
  simp [qTarget, Polynomial.coeff_mul, quotient, qSquare,
    denote, castCoefficients]
  decide

theorem factor_109 : factorTarget.coeff 109 = (denote factorProduct).coeff 109 := by
  simp [factorTarget, Polynomial.coeff_mul, psi8SqPsi2,
    nineSquare, factorProduct, denote, castCoefficients]
  decide

theorem q_110 : qTarget.coeff 110 = (denote qSquare).coeff 110 := by
  simp [qTarget, Polynomial.coeff_mul, quotient, qSquare,
    denote, castCoefficients]
  decide

theorem factor_110 : factorTarget.coeff 110 = (denote factorProduct).coeff 110 := by
  simp [factorTarget, Polynomial.coeff_mul, psi8SqPsi2,
    nineSquare, factorProduct, denote, castCoefficients]
  decide

end Cryptopals.SchoofPsi17NineProductsCoeffStage36
