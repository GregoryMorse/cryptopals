import SchoofPsi17NineProductsData

namespace Cryptopals.SchoofPsi17NineProductsCoeffStage26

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

theorem q_78 : qTarget.coeff 78 = (denote qSquare).coeff 78 := by
  simp [qTarget, Polynomial.coeff_mul, quotient, qSquare,
    denote, castCoefficients]
  decide

theorem factor_78 : factorTarget.coeff 78 = (denote factorProduct).coeff 78 := by
  simp [factorTarget, Polynomial.coeff_mul, psi8SqPsi2,
    nineSquare, factorProduct, denote, castCoefficients]
  decide

theorem q_79 : qTarget.coeff 79 = (denote qSquare).coeff 79 := by
  simp [qTarget, Polynomial.coeff_mul, quotient, qSquare,
    denote, castCoefficients]
  decide

theorem factor_79 : factorTarget.coeff 79 = (denote factorProduct).coeff 79 := by
  simp [factorTarget, Polynomial.coeff_mul, psi8SqPsi2,
    nineSquare, factorProduct, denote, castCoefficients]
  decide

theorem q_80 : qTarget.coeff 80 = (denote qSquare).coeff 80 := by
  simp [qTarget, Polynomial.coeff_mul, quotient, qSquare,
    denote, castCoefficients]
  decide

theorem factor_80 : factorTarget.coeff 80 = (denote factorProduct).coeff 80 := by
  simp [factorTarget, Polynomial.coeff_mul, psi8SqPsi2,
    nineSquare, factorProduct, denote, castCoefficients]
  decide

end Cryptopals.SchoofPsi17NineProductsCoeffStage26
