import SchoofPsi19TenAltFactorData

namespace Cryptopals.SchoofPsi19TenAltFactorOuterStage11

open Cryptopals.SchoofPsi19TenAltFactorData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_33 :
    (denote middle * denote Cryptopals.SchoofPsi17EightXData.psi8SqPsi2).coeff 33 =
      (denote Cryptopals.SchoofPsi19TenAltData.factor).coeff 33 := by
  simp [Polynomial.coeff_mul, middle, Cryptopals.SchoofPsi17EightXData.psi8SqPsi2, Cryptopals.SchoofPsi19TenAltData.factor,
    denote, castCoefficients]
  decide

theorem coeff_34 :
    (denote middle * denote Cryptopals.SchoofPsi17EightXData.psi8SqPsi2).coeff 34 =
      (denote Cryptopals.SchoofPsi19TenAltData.factor).coeff 34 := by
  simp [Polynomial.coeff_mul, middle, Cryptopals.SchoofPsi17EightXData.psi8SqPsi2, Cryptopals.SchoofPsi19TenAltData.factor,
    denote, castCoefficients]
  decide

theorem coeff_35 :
    (denote middle * denote Cryptopals.SchoofPsi17EightXData.psi8SqPsi2).coeff 35 =
      (denote Cryptopals.SchoofPsi19TenAltData.factor).coeff 35 := by
  simp [Polynomial.coeff_mul, middle, Cryptopals.SchoofPsi17EightXData.psi8SqPsi2, Cryptopals.SchoofPsi19TenAltData.factor,
    denote, castCoefficients]
  decide

end Cryptopals.SchoofPsi19TenAltFactorOuterStage11
