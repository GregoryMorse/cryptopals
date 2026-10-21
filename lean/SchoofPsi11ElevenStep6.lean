import SchoofPsi11ElevenData

/-! Kernel-checked source multiplication for classical Ψ₁₁. -/
namespace Cryptopals.SchoofPsi11ElevenStep6

open Cryptopals.SchoofPsi11ElevenData
open Cryptopals.SchoofPsi7PublishedRecurrenceData
open Cryptopals.SchoofPsi7PublishedData
open Cryptopals.SchoofIntBridge

theorem eleven_right :
    multiplyIntegerLoops field elevenRightInner psi2Square = elevenRight := by
  set_option maxRecDepth 8192 in
  decide

end Cryptopals.SchoofPsi11ElevenStep6
