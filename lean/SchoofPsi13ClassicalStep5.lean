import SchoofPsi13ClassicalStep4

/-! One kernel-checked source recurrence product. -/
namespace Cryptopals.SchoofPsi13ClassicalStep5

open Cryptopals.SchoofPsi13ClassicalData
open Cryptopals.SchoofPsi7PublishedRecurrenceData
open Cryptopals.SchoofPsi11ElevenData
open Cryptopals.SchoofIntBridge

theorem psi7Square_step : multiplyIntegerLoops field psi7 psi7 = psi7Square := by
  set_option maxRecDepth 8192 in
  decide +kernel

end Cryptopals.SchoofPsi13ClassicalStep5
