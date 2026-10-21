import SchoofPsi19TenAltData

namespace Cryptopals.SchoofPsi19TenAltProductCoeffStage56

open Cryptopals.SchoofPsi19TenAltData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_168 :
    (denote phi10 * denote factor).coeff 168 =
      (denote sourceX).coeff 168 := by
  simp [Polynomial.coeff_mul, phi10,
    Cryptopals.SchoofPsi19TenAltData.factor, sourceX,
    denote, castCoefficients]
  decide

theorem coeff_169 :
    (denote phi10 * denote factor).coeff 169 =
      (denote sourceX).coeff 169 := by
  simp [Polynomial.coeff_mul, phi10,
    Cryptopals.SchoofPsi19TenAltData.factor, sourceX,
    denote, castCoefficients]
  decide

theorem coeff_170 :
    (denote phi10 * denote factor).coeff 170 =
      (denote sourceX).coeff 170 := by
  simp [Polynomial.coeff_mul, phi10,
    Cryptopals.SchoofPsi19TenAltData.factor, sourceX,
    denote, castCoefficients]
  decide

end Cryptopals.SchoofPsi19TenAltProductCoeffStage56
