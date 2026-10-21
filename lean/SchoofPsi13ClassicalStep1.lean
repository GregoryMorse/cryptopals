import SchoofPsi13ClassicalStep0

/-! One kernel-checked source recurrence product. -/
namespace Cryptopals.SchoofPsi13ClassicalStep1

open Cryptopals.SchoofPsi13ClassicalData
open Cryptopals.SchoofPsi7PublishedRecurrenceData
open Cryptopals.SchoofPsi11ElevenData
open Cryptopals.SchoofIntBridge

theorem eightInner_step : sourceIntegerDifference field eightLeft psi5Square = eightInner := by
  set_option maxRecDepth 8192 in
  decide +kernel

end Cryptopals.SchoofPsi13ClassicalStep1
