import SchoofPsi19TenAltFactorData

namespace Cryptopals.SchoofPsi19TenAltFactorOuterStage8

open Cryptopals.SchoofPsi19TenAltFactorData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_24 :
    (denote middle * denote Cryptopals.SchoofPsi17EightXData.psi8SqPsi2).coeff 24 =
      (denote Cryptopals.SchoofPsi19TenAltData.factor).coeff 24 := by
  simp [Polynomial.coeff_mul, middle, Cryptopals.SchoofPsi17EightXData.psi8SqPsi2, Cryptopals.SchoofPsi19TenAltData.factor,
    denote, castCoefficients]
  decide

theorem coeff_25 :
    (denote middle * denote Cryptopals.SchoofPsi17EightXData.psi8SqPsi2).coeff 25 =
      (denote Cryptopals.SchoofPsi19TenAltData.factor).coeff 25 := by
  simp [Polynomial.coeff_mul, middle, Cryptopals.SchoofPsi17EightXData.psi8SqPsi2, Cryptopals.SchoofPsi19TenAltData.factor,
    denote, castCoefficients]
  decide

theorem coeff_26 :
    (denote middle * denote Cryptopals.SchoofPsi17EightXData.psi8SqPsi2).coeff 26 =
      (denote Cryptopals.SchoofPsi19TenAltData.factor).coeff 26 := by
  simp [Polynomial.coeff_mul, middle, Cryptopals.SchoofPsi17EightXData.psi8SqPsi2, Cryptopals.SchoofPsi19TenAltData.factor,
    denote, castCoefficients]
  decide

end Cryptopals.SchoofPsi19TenAltFactorOuterStage8
