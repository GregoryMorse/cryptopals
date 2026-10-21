import SchoofPsi19TenAltData

namespace Cryptopals.SchoofPsi19TenAltProductCoeffStage49

open Cryptopals.SchoofPsi19TenAltData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_147 :
    (denote phi10 * denote factor).coeff 147 =
      (denote sourceX).coeff 147 := by
  simp [Polynomial.coeff_mul, phi10,
    Cryptopals.SchoofPsi19TenAltData.factor, sourceX,
    denote, castCoefficients]
  decide

theorem coeff_148 :
    (denote phi10 * denote factor).coeff 148 =
      (denote sourceX).coeff 148 := by
  simp [Polynomial.coeff_mul, phi10,
    Cryptopals.SchoofPsi19TenAltData.factor, sourceX,
    denote, castCoefficients]
  decide

theorem coeff_149 :
    (denote phi10 * denote factor).coeff 149 =
      (denote sourceX).coeff 149 := by
  simp [Polynomial.coeff_mul, phi10,
    Cryptopals.SchoofPsi19TenAltData.factor, sourceX,
    denote, castCoefficients]
  decide

end Cryptopals.SchoofPsi19TenAltProductCoeffStage49
