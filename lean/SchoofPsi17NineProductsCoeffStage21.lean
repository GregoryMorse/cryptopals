import SchoofPsi17NineProductsData

namespace Cryptopals.SchoofPsi17NineProductsCoeffStage21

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

theorem q_63 : qTarget.coeff 63 = (denote qSquare).coeff 63 := by
  simp [qTarget, Polynomial.coeff_mul, quotient, qSquare,
    denote, castCoefficients]
  decide

theorem factor_63 : factorTarget.coeff 63 = (denote factorProduct).coeff 63 := by
  simp [factorTarget, Polynomial.coeff_mul, psi8SqPsi2,
    nineSquare, factorProduct, denote, castCoefficients]
  decide

theorem q_64 : qTarget.coeff 64 = (denote qSquare).coeff 64 := by
  simp [qTarget, Polynomial.coeff_mul, quotient, qSquare,
    denote, castCoefficients]
  decide

theorem factor_64 : factorTarget.coeff 64 = (denote factorProduct).coeff 64 := by
  simp [factorTarget, Polynomial.coeff_mul, psi8SqPsi2,
    nineSquare, factorProduct, denote, castCoefficients]
  decide

theorem q_65 : qTarget.coeff 65 = (denote qSquare).coeff 65 := by
  simp [qTarget, Polynomial.coeff_mul, quotient, qSquare,
    denote, castCoefficients]
  decide

theorem factor_65 : factorTarget.coeff 65 = (denote factorProduct).coeff 65 := by
  simp [factorTarget, Polynomial.coeff_mul, psi8SqPsi2,
    nineSquare, factorProduct, denote, castCoefficients]
  decide

end Cryptopals.SchoofPsi17NineProductsCoeffStage21
