import Timing32FirstShuffle
import Timing32SecondShuffle

/-! Two consecutive source-form Fisher–Yates samplers over one SHA-256
counter stream. Both shuffles finish without a rejected draw or exhaustion. -/
namespace Cryptopals.NoisyTiming
open Cryptopals.FixedXor Cryptopals.SingleByteXor

def firstTwoShuffleOffsetRun : Option Nat :=
  (timingShuffleOffsetRun (fixtureStream (ascii "Timing attacker") 66)
    0 0 255).bind fun afterFirst =>
      timingShuffleOffsetRun
        (fixtureStream (ascii "Timing attacker") 66) afterFirst 0 255

theorem first_two_shuffle_offset_run : firstTwoShuffleOffsetRun = some 2040 := by
  unfold firstTwoShuffleOffsetRun
  rw [first_shuffle_long_stream_run]
  rw [Option.bind_some]
  exact second_shuffle_full_stream_run

end Cryptopals.NoisyTiming
