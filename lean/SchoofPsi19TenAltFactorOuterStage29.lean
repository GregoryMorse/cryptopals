import SchoofPsi19TenAltFactorData

namespace Cryptopals.SchoofPsi19TenAltFactorOuterStage29

open Cryptopals.SchoofPsi19TenAltFactorData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_87 :
    (denote middle * denote Cryptopals.SchoofPsi17EightXData.psi8SqPsi2).coeff 87 =
      (denote Cryptopals.SchoofPsi19TenAltData.factor).coeff 87 := by
  simp [Polynomial.coeff_mul, middle, Cryptopals.SchoofPsi17EightXData.psi8SqPsi2, Cryptopals.SchoofPsi19TenAltData.factor,
    denote, castCoefficients]
  decide

theorem coeff_88 :
    (denote middle * denote Cryptopals.SchoofPsi17EightXData.psi8SqPsi2).coeff 88 =
      (denote Cryptopals.SchoofPsi19TenAltData.factor).coeff 88 := by
  simp [Polynomial.coeff_mul, middle, Cryptopals.SchoofPsi17EightXData.psi8SqPsi2, Cryptopals.SchoofPsi19TenAltData.factor,
    denote, castCoefficients]
  decide

theorem coeff_89 :
    (denote middle * denote Cryptopals.SchoofPsi17EightXData.psi8SqPsi2).coeff 89 =
      (denote Cryptopals.SchoofPsi19TenAltData.factor).coeff 89 := by
  simp [Polynomial.coeff_mul, middle, Cryptopals.SchoofPsi17EightXData.psi8SqPsi2, Cryptopals.SchoofPsi19TenAltData.factor,
    denote, castCoefficients]
  decide

end Cryptopals.SchoofPsi19TenAltFactorOuterStage29
