import SchoofPsi19TenAltFactorData

namespace Cryptopals.SchoofPsi19TenAltFactorInnerStage11

open Cryptopals.SchoofPsi19TenAltFactorData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_33 :
    (denote Cryptopals.SchoofPsi11ElevenData.psi6Square * denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2Square).coeff 33 =
      (denote middle).coeff 33 := by
  simp [Polynomial.coeff_mul, Cryptopals.SchoofPsi11ElevenData.psi6Square, Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2Square, middle,
    denote, castCoefficients]
  decide

theorem coeff_34 :
    (denote Cryptopals.SchoofPsi11ElevenData.psi6Square * denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2Square).coeff 34 =
      (denote middle).coeff 34 := by
  simp [Polynomial.coeff_mul, Cryptopals.SchoofPsi11ElevenData.psi6Square, Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2Square, middle,
    denote, castCoefficients]
  decide

theorem coeff_35 :
    (denote Cryptopals.SchoofPsi11ElevenData.psi6Square * denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2Square).coeff 35 =
      (denote middle).coeff 35 := by
  simp [Polynomial.coeff_mul, Cryptopals.SchoofPsi11ElevenData.psi6Square, Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2Square, middle,
    denote, castCoefficients]
  decide

end Cryptopals.SchoofPsi19TenAltFactorInnerStage11
