import SchoofPsi13ClassicalStep5

/-! One kernel-checked source recurrence product. -/
namespace Cryptopals.SchoofPsi13ClassicalStep6

open Cryptopals.SchoofPsi13ClassicalData
open Cryptopals.SchoofPsi7PublishedRecurrenceData
open Cryptopals.SchoofPsi11ElevenData
open Cryptopals.SchoofIntBridge

theorem psi7Cube_step : multiplyIntegerLoops field psi7Square psi7 = psi7Cube := by
  set_option maxRecDepth 8192 in
  decide +kernel

end Cryptopals.SchoofPsi13ClassicalStep6
