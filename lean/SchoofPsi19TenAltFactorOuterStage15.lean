import SchoofPsi19TenAltFactorData

namespace Cryptopals.SchoofPsi19TenAltFactorOuterStage15

open Cryptopals.SchoofPsi19TenAltFactorData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_45 :
    (denote middle * denote Cryptopals.SchoofPsi17EightXData.psi8SqPsi2).coeff 45 =
      (denote Cryptopals.SchoofPsi19TenAltData.factor).coeff 45 := by
  simp [Polynomial.coeff_mul, middle, Cryptopals.SchoofPsi17EightXData.psi8SqPsi2, Cryptopals.SchoofPsi19TenAltData.factor,
    denote, castCoefficients]
  decide

theorem coeff_46 :
    (denote middle * denote Cryptopals.SchoofPsi17EightXData.psi8SqPsi2).coeff 46 =
      (denote Cryptopals.SchoofPsi19TenAltData.factor).coeff 46 := by
  simp [Polynomial.coeff_mul, middle, Cryptopals.SchoofPsi17EightXData.psi8SqPsi2, Cryptopals.SchoofPsi19TenAltData.factor,
    denote, castCoefficients]
  decide

theorem coeff_47 :
    (denote middle * denote Cryptopals.SchoofPsi17EightXData.psi8SqPsi2).coeff 47 =
      (denote Cryptopals.SchoofPsi19TenAltData.factor).coeff 47 := by
  simp [Polynomial.coeff_mul, middle, Cryptopals.SchoofPsi17EightXData.psi8SqPsi2, Cryptopals.SchoofPsi19TenAltData.factor,
    denote, castCoefficients]
  decide

end Cryptopals.SchoofPsi19TenAltFactorOuterStage15
