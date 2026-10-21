import SchoofPsi11ElevenData

/-! Kernel-checked source multiplication for classical Ψ₁₁. -/
namespace Cryptopals.SchoofPsi11ElevenStep1

open Cryptopals.SchoofPsi11ElevenData
open Cryptopals.SchoofPsi7PublishedRecurrenceData
open Cryptopals.SchoofPsi7PublishedData
open Cryptopals.SchoofIntBridge

theorem psi5_cube :
    multiplyIntegerLoops field psi5Square psi5 = psi5Cube := by
  set_option maxRecDepth 8192 in
  decide

end Cryptopals.SchoofPsi11ElevenStep1
