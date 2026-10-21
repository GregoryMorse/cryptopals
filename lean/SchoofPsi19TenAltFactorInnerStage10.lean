import SchoofPsi19TenAltFactorData

namespace Cryptopals.SchoofPsi19TenAltFactorInnerStage10

open Cryptopals.SchoofPsi19TenAltFactorData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_30 :
    (denote Cryptopals.SchoofPsi11ElevenData.psi6Square * denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2Square).coeff 30 =
      (denote middle).coeff 30 := by
  simp [Polynomial.coeff_mul, Cryptopals.SchoofPsi11ElevenData.psi6Square, Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2Square, middle,
    denote, castCoefficients]
  decide

theorem coeff_31 :
    (denote Cryptopals.SchoofPsi11ElevenData.psi6Square * denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2Square).coeff 31 =
      (denote middle).coeff 31 := by
  simp [Polynomial.coeff_mul, Cryptopals.SchoofPsi11ElevenData.psi6Square, Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2Square, middle,
    denote, castCoefficients]
  decide

theorem coeff_32 :
    (denote Cryptopals.SchoofPsi11ElevenData.psi6Square * denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2Square).coeff 32 =
      (denote middle).coeff 32 := by
  simp [Polynomial.coeff_mul, Cryptopals.SchoofPsi11ElevenData.psi6Square, Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2Square, middle,
    denote, castCoefficients]
  decide

end Cryptopals.SchoofPsi19TenAltFactorInnerStage10
