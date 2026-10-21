import SchoofPsi13ClassicalStep1

/-! One kernel-checked source recurrence product. -/
namespace Cryptopals.SchoofPsi13ClassicalStep2

open Cryptopals.SchoofPsi13ClassicalData
open Cryptopals.SchoofPsi7PublishedRecurrenceData
open Cryptopals.SchoofPsi11ElevenData
open Cryptopals.SchoofIntBridge

theorem psi8_step : multiplyIntegerLoops field psi4 eightInner = psi8 := by
  set_option maxRecDepth 8192 in
  decide +kernel

end Cryptopals.SchoofPsi13ClassicalStep2
