import SchoofPsi19TenAltFactorData

namespace Cryptopals.SchoofPsi19TenAltFactorInnerStage5

open Cryptopals.SchoofPsi19TenAltFactorData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_15 :
    (denote Cryptopals.SchoofPsi11ElevenData.psi6Square * denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2Square).coeff 15 =
      (denote middle).coeff 15 := by
  simp [Polynomial.coeff_mul, Cryptopals.SchoofPsi11ElevenData.psi6Square, Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2Square, middle,
    denote, castCoefficients]
  decide

theorem coeff_16 :
    (denote Cryptopals.SchoofPsi11ElevenData.psi6Square * denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2Square).coeff 16 =
      (denote middle).coeff 16 := by
  simp [Polynomial.coeff_mul, Cryptopals.SchoofPsi11ElevenData.psi6Square, Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2Square, middle,
    denote, castCoefficients]
  decide

theorem coeff_17 :
    (denote Cryptopals.SchoofPsi11ElevenData.psi6Square * denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2Square).coeff 17 =
      (denote middle).coeff 17 := by
  simp [Polynomial.coeff_mul, Cryptopals.SchoofPsi11ElevenData.psi6Square, Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2Square, middle,
    denote, castCoefficients]
  decide

end Cryptopals.SchoofPsi19TenAltFactorInnerStage5
