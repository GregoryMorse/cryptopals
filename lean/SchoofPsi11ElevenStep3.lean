import SchoofPsi11ElevenData

/-! Kernel-checked source multiplication for classical Ψ₁₁. -/
namespace Cryptopals.SchoofPsi11ElevenStep3

open Cryptopals.SchoofPsi11ElevenData
open Cryptopals.SchoofPsi7PublishedRecurrenceData
open Cryptopals.SchoofPsi7PublishedData
open Cryptopals.SchoofIntBridge

theorem psi6_cube :
    multiplyIntegerLoops field psi6Square Cryptopals.SchoofPsi11SixData.coefficients = psi6Cube := by
  set_option maxRecDepth 8192 in
  decide

end Cryptopals.SchoofPsi11ElevenStep3
