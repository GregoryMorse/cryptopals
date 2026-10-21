import SchoofPsi19TenAltData

namespace Cryptopals.SchoofPsi19TenAltProductCoeffStage26

open Cryptopals.SchoofPsi19TenAltData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_78 :
    (denote phi10 * denote factor).coeff 78 =
      (denote sourceX).coeff 78 := by
  simp [Polynomial.coeff_mul, phi10,
    Cryptopals.SchoofPsi19TenAltData.factor, sourceX,
    denote, castCoefficients]
  decide

theorem coeff_79 :
    (denote phi10 * denote factor).coeff 79 =
      (denote sourceX).coeff 79 := by
  simp [Polynomial.coeff_mul, phi10,
    Cryptopals.SchoofPsi19TenAltData.factor, sourceX,
    denote, castCoefficients]
  decide

theorem coeff_80 :
    (denote phi10 * denote factor).coeff 80 =
      (denote sourceX).coeff 80 := by
  simp [Polynomial.coeff_mul, phi10,
    Cryptopals.SchoofPsi19TenAltData.factor, sourceX,
    denote, castCoefficients]
  decide

end Cryptopals.SchoofPsi19TenAltProductCoeffStage26
