import SchoofPsi19TenAltFactorData

namespace Cryptopals.SchoofPsi19TenAltFactorOuterStage28

open Cryptopals.SchoofPsi19TenAltFactorData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_84 :
    (denote middle * denote Cryptopals.SchoofPsi17EightXData.psi8SqPsi2).coeff 84 =
      (denote Cryptopals.SchoofPsi19TenAltData.factor).coeff 84 := by
  simp [Polynomial.coeff_mul, middle, Cryptopals.SchoofPsi17EightXData.psi8SqPsi2, Cryptopals.SchoofPsi19TenAltData.factor,
    denote, castCoefficients]
  decide

theorem coeff_85 :
    (denote middle * denote Cryptopals.SchoofPsi17EightXData.psi8SqPsi2).coeff 85 =
      (denote Cryptopals.SchoofPsi19TenAltData.factor).coeff 85 := by
  simp [Polynomial.coeff_mul, middle, Cryptopals.SchoofPsi17EightXData.psi8SqPsi2, Cryptopals.SchoofPsi19TenAltData.factor,
    denote, castCoefficients]
  decide

theorem coeff_86 :
    (denote middle * denote Cryptopals.SchoofPsi17EightXData.psi8SqPsi2).coeff 86 =
      (denote Cryptopals.SchoofPsi19TenAltData.factor).coeff 86 := by
  simp [Polynomial.coeff_mul, middle, Cryptopals.SchoofPsi17EightXData.psi8SqPsi2, Cryptopals.SchoofPsi19TenAltData.factor,
    denote, castCoefficients]
  decide

end Cryptopals.SchoofPsi19TenAltFactorOuterStage28
