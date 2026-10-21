import SchoofPsi11ElevenData

/-! The classical Ψ₁₁ recurrence equals the published coefficient array. -/
namespace Cryptopals.SchoofPsi11ElevenStep7

open Cryptopals.SchoofPsi11ElevenData
open Cryptopals.SchoofPsi7PublishedData
open Cryptopals.SchoofIntBridge

theorem eleven_difference :
    sourceIntegerDifference field elevenLeft elevenRight =
      Cryptopals.SchoofPsi11PublishedData.coefficients := by
  set_option maxRecDepth 8192 in
  decide

end Cryptopals.SchoofPsi11ElevenStep7
