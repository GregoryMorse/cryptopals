import SchoofPsi19TenAltFactorData

namespace Cryptopals.SchoofPsi19TenAltFactorInnerStage3

open Cryptopals.SchoofPsi19TenAltFactorData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_9 :
    (denote Cryptopals.SchoofPsi11ElevenData.psi6Square * denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2Square).coeff 9 =
      (denote middle).coeff 9 := by
  simp [Polynomial.coeff_mul, Cryptopals.SchoofPsi11ElevenData.psi6Square, Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2Square, middle,
    denote, castCoefficients]
  decide

theorem coeff_10 :
    (denote Cryptopals.SchoofPsi11ElevenData.psi6Square * denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2Square).coeff 10 =
      (denote middle).coeff 10 := by
  simp [Polynomial.coeff_mul, Cryptopals.SchoofPsi11ElevenData.psi6Square, Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2Square, middle,
    denote, castCoefficients]
  decide

theorem coeff_11 :
    (denote Cryptopals.SchoofPsi11ElevenData.psi6Square * denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2Square).coeff 11 =
      (denote middle).coeff 11 := by
  simp [Polynomial.coeff_mul, Cryptopals.SchoofPsi11ElevenData.psi6Square, Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2Square, middle,
    denote, castCoefficients]
  decide

end Cryptopals.SchoofPsi19TenAltFactorInnerStage3
