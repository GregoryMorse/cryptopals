import Timing32NoiseBlocks046458
import Timing32NoiseBlocks130514
import Mathlib.Tactic.NormNum

/-! The two rejected 32-bit draws in the fixed Challenge 32 noise stream.
These proofs cover the exceptional sampler branches, not every intervening
accepted draw or the full attack transcript. -/
namespace Cryptopals.NoisyTiming
open Cryptopals.FixedXor Cryptopals.SingleByteXor

theorem noise_draw_371664 :
    fixtureRead (fixtureStream (ascii "Timing noise") 158094) (4 * 371664) 4 =
      [0xff, 0xff, 0xed, 0xb4] := by
  have h := fixture_read_draw (ascii "Timing noise") 158094 371664 (by decide)
  norm_num at h
  simpa [noise_block_46458, fixtureRead] using h

theorem noise_draw_371665 :
    fixtureRead (fixtureStream (ascii "Timing noise") 158094) (4 * 371665) 4 =
      [0xa8, 0x68, 0x08, 0x9d] := by
  have h := fixture_read_draw (ascii "Timing noise") 158094 371665 (by decide)
  norm_num at h
  simpa [noise_block_46458, fixtureRead] using h

theorem noise_draw_1044117 :
    fixtureRead (fixtureStream (ascii "Timing noise") 158094) (4 * 1044117) 4 =
      [0xff, 0xff, 0xec, 0x45] := by
  have h := fixture_read_draw (ascii "Timing noise") 158094 1044117 (by decide)
  norm_num at h
  simpa [noise_block_130514, fixtureRead] using h

theorem noise_draw_1044118 :
    fixtureRead (fixtureStream (ascii "Timing noise") 158094) (4 * 1044118) 4 =
      [0xd4, 0xbe, 0xd5, 0x16] := by
  have h := fixture_read_draw (ascii "Timing noise") 158094 1044118 (by decide)
  norm_num at h
  simpa [noise_block_130514, fixtureRead] using h

theorem first_noise_rejection_then_accept :
    fixtureBelow (fixtureStream (ascii "Timing noise") 158094) 1486656 8001 256 =
      some (5108, 1486664) := by
  have reject : ¬ fixtureWord32
      (fixtureRead (fixtureStream (ascii "Timing noise") 158094) 1486656 4) <
        2 ^ 32 - 2 ^ 32 % 8001 := by
    rw [show 1486656 = 4 * 371664 by decide, noise_draw_371664]
    norm_num [fixtureWord32]
  have accept : fixtureWord32
      (fixtureRead (fixtureStream (ascii "Timing noise") 158094) (1486656 + 4) 4) <
        2 ^ 32 - 2 ^ 32 % 8001 := by
    rw [show 1486656 + 4 = 4 * 371665 by decide, noise_draw_371665]
    norm_num [fixtureWord32]
  have h := fixture_below_second
    (fixtureStream (ascii "Timing noise") 158094) 1486656 8001 254 reject accept
  rw [show 1486656 + 4 = 4 * 371665 by decide, noise_draw_371665] at h
  norm_num [fixtureWord32] at h
  exact h

theorem second_noise_rejection_then_accept :
    fixtureBelow (fixtureStream (ascii "Timing noise") 158094) 4176468 8001 256 =
      some (6079, 4176476) := by
  have reject : ¬ fixtureWord32
      (fixtureRead (fixtureStream (ascii "Timing noise") 158094) 4176468 4) <
        2 ^ 32 - 2 ^ 32 % 8001 := by
    rw [show 4176468 = 4 * 1044117 by decide, noise_draw_1044117]
    norm_num [fixtureWord32]
  have accept : fixtureWord32
      (fixtureRead (fixtureStream (ascii "Timing noise") 158094) (4176468 + 4) 4) <
        2 ^ 32 - 2 ^ 32 % 8001 := by
    rw [show 4176468 + 4 = 4 * 1044118 by decide, noise_draw_1044118]
    norm_num [fixtureWord32]
  have h := fixture_below_second
    (fixtureStream (ascii "Timing noise") 158094) 4176468 8001 254 reject accept
  rw [show 4176468 + 4 = 4 * 1044118 by decide, noise_draw_1044118] at h
  norm_num [fixtureWord32] at h
  exact h

end Cryptopals.NoisyTiming
