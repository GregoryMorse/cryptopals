import SchoofPsi17NineProductsData

namespace Cryptopals.SchoofPsi17NineProductsCoeffStage6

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

theorem q_18 : qTarget.coeff 18 = (denote qSquare).coeff 18 := by
  simp [qTarget, Polynomial.coeff_mul, quotient, qSquare,
    denote, castCoefficients]
  decide

theorem factor_18 : factorTarget.coeff 18 = (denote factorProduct).coeff 18 := by
  simp [factorTarget, Polynomial.coeff_mul, psi8SqPsi2,
    nineSquare, factorProduct, denote, castCoefficients]
  decide

theorem q_19 : qTarget.coeff 19 = (denote qSquare).coeff 19 := by
  simp [qTarget, Polynomial.coeff_mul, quotient, qSquare,
    denote, castCoefficients]
  decide

theorem factor_19 : factorTarget.coeff 19 = (denote factorProduct).coeff 19 := by
  simp [factorTarget, Polynomial.coeff_mul, psi8SqPsi2,
    nineSquare, factorProduct, denote, castCoefficients]
  decide

theorem q_20 : qTarget.coeff 20 = (denote qSquare).coeff 20 := by
  simp [qTarget, Polynomial.coeff_mul, quotient, qSquare,
    denote, castCoefficients]
  decide

theorem factor_20 : factorTarget.coeff 20 = (denote factorProduct).coeff 20 := by
  simp [factorTarget, Polynomial.coeff_mul, psi8SqPsi2,
    nineSquare, factorProduct, denote, castCoefficients]
  decide

end Cryptopals.SchoofPsi17NineProductsCoeffStage6
