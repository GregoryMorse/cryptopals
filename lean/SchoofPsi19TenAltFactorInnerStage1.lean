import SchoofPsi19TenAltFactorData

namespace Cryptopals.SchoofPsi19TenAltFactorInnerStage1

open Cryptopals.SchoofPsi19TenAltFactorData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_3 :
    (denote Cryptopals.SchoofPsi11ElevenData.psi6Square * denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2Square).coeff 3 =
      (denote middle).coeff 3 := by
  simp [Polynomial.coeff_mul, Cryptopals.SchoofPsi11ElevenData.psi6Square, Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2Square, middle,
    denote, castCoefficients]
  decide

theorem coeff_4 :
    (denote Cryptopals.SchoofPsi11ElevenData.psi6Square * denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2Square).coeff 4 =
      (denote middle).coeff 4 := by
  simp [Polynomial.coeff_mul, Cryptopals.SchoofPsi11ElevenData.psi6Square, Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2Square, middle,
    denote, castCoefficients]
  decide

theorem coeff_5 :
    (denote Cryptopals.SchoofPsi11ElevenData.psi6Square * denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2Square).coeff 5 =
      (denote middle).coeff 5 := by
  simp [Polynomial.coeff_mul, Cryptopals.SchoofPsi11ElevenData.psi6Square, Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2Square, middle,
    denote, castCoefficients]
  decide

end Cryptopals.SchoofPsi19TenAltFactorInnerStage1
