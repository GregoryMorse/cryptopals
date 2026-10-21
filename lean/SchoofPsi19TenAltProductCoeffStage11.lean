import SchoofPsi19TenAltData

namespace Cryptopals.SchoofPsi19TenAltProductCoeffStage11

open Cryptopals.SchoofPsi19TenAltData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_33 :
    (denote phi10 * denote factor).coeff 33 =
      (denote sourceX).coeff 33 := by
  simp [Polynomial.coeff_mul, phi10,
    Cryptopals.SchoofPsi19TenAltData.factor, sourceX,
    denote, castCoefficients]
  decide

theorem coeff_34 :
    (denote phi10 * denote factor).coeff 34 =
      (denote sourceX).coeff 34 := by
  simp [Polynomial.coeff_mul, phi10,
    Cryptopals.SchoofPsi19TenAltData.factor, sourceX,
    denote, castCoefficients]
  decide

theorem coeff_35 :
    (denote phi10 * denote factor).coeff 35 =
      (denote sourceX).coeff 35 := by
  simp [Polynomial.coeff_mul, phi10,
    Cryptopals.SchoofPsi19TenAltData.factor, sourceX,
    denote, castCoefficients]
  decide

end Cryptopals.SchoofPsi19TenAltProductCoeffStage11
