import SchoofPsi19TenAltData

namespace Cryptopals.SchoofPsi19TenAltProductCoeffStage24

open Cryptopals.SchoofPsi19TenAltData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_72 :
    (denote phi10 * denote factor).coeff 72 =
      (denote sourceX).coeff 72 := by
  simp [Polynomial.coeff_mul, phi10,
    Cryptopals.SchoofPsi19TenAltData.factor, sourceX,
    denote, castCoefficients]
  decide

theorem coeff_73 :
    (denote phi10 * denote factor).coeff 73 =
      (denote sourceX).coeff 73 := by
  simp [Polynomial.coeff_mul, phi10,
    Cryptopals.SchoofPsi19TenAltData.factor, sourceX,
    denote, castCoefficients]
  decide

theorem coeff_74 :
    (denote phi10 * denote factor).coeff 74 =
      (denote sourceX).coeff 74 := by
  simp [Polynomial.coeff_mul, phi10,
    Cryptopals.SchoofPsi19TenAltData.factor, sourceX,
    denote, castCoefficients]
  decide

end Cryptopals.SchoofPsi19TenAltProductCoeffStage24
