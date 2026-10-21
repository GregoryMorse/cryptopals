import SchoofPsi13ClassicalStep3

/-! One kernel-checked source recurrence product. -/
namespace Cryptopals.SchoofPsi13ClassicalStep4

open Cryptopals.SchoofPsi13ClassicalData
open Cryptopals.SchoofPsi7PublishedRecurrenceData
open Cryptopals.SchoofPsi11ElevenData
open Cryptopals.SchoofIntBridge

theorem thirteenLeft_step : multiplyIntegerLoops field psi8 thirteenInner = thirteenLeft := by
  set_option maxRecDepth 8192 in
  decide +kernel

end Cryptopals.SchoofPsi13ClassicalStep4
