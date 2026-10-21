import SchoofPsi11ElevenData

/-! Kernel-checked source multiplication for classical Ψ₁₁. -/
namespace Cryptopals.SchoofPsi11ElevenStep5

open Cryptopals.SchoofPsi11ElevenData
open Cryptopals.SchoofPsi7PublishedRecurrenceData
open Cryptopals.SchoofPsi7PublishedData
open Cryptopals.SchoofIntBridge

theorem eleven_right_inner :
    multiplyIntegerLoops field psi4 psi6Cube = elevenRightInner := by
  set_option maxRecDepth 8192 in
  decide

end Cryptopals.SchoofPsi11ElevenStep5
