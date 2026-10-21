import SchoofPsi17NineProductsData

namespace Cryptopals.SchoofPsi17NineProductsCoeffStage17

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

theorem q_51 : qTarget.coeff 51 = (denote qSquare).coeff 51 := by
  simp [qTarget, Polynomial.coeff_mul, quotient, qSquare,
    denote, castCoefficients]
  decide

theorem factor_51 : factorTarget.coeff 51 = (denote factorProduct).coeff 51 := by
  simp [factorTarget, Polynomial.coeff_mul, psi8SqPsi2,
    nineSquare, factorProduct, denote, castCoefficients]
  decide

theorem q_52 : qTarget.coeff 52 = (denote qSquare).coeff 52 := by
  simp [qTarget, Polynomial.coeff_mul, quotient, qSquare,
    denote, castCoefficients]
  decide

theorem factor_52 : factorTarget.coeff 52 = (denote factorProduct).coeff 52 := by
  simp [factorTarget, Polynomial.coeff_mul, psi8SqPsi2,
    nineSquare, factorProduct, denote, castCoefficients]
  decide

theorem q_53 : qTarget.coeff 53 = (denote qSquare).coeff 53 := by
  simp [qTarget, Polynomial.coeff_mul, quotient, qSquare,
    denote, castCoefficients]
  decide

theorem factor_53 : factorTarget.coeff 53 = (denote factorProduct).coeff 53 := by
  simp [factorTarget, Polynomial.coeff_mul, psi8SqPsi2,
    nineSquare, factorProduct, denote, castCoefficients]
  decide

end Cryptopals.SchoofPsi17NineProductsCoeffStage17
