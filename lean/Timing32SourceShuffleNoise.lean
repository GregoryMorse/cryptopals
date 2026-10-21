import Timing32ShuffleInvariant
import Timing32ShuffleNoiseLaw
import Mathlib.Data.List.NodupEquivFin

/-! The source-shaped Fisher–Yates order supplies the finite permutation
needed by the noise-table exchangeability theorem. -/
namespace Cryptopals.NoisyTiming

open Cryptopals.FixedXor Cryptopals.SingleByteXor

private def byteOrder (words : List Nat) : List Byte :=
  (timingShuffleOrder words).toList.map (BitVec.ofNat 8)

theorem byte_order_length (words : List Nat) (hwords : words.length = 255) :
    (byteOrder words).length = 256 := by
  have h := (timing_shuffle_byte_order_perm words hwords).length_eq
  change (byteOrder words).length = keys.length at h
  simpa only [keys, List.length_ofFn] using h

/-- Visit slots and bytes are equivalent for every complete 255-draw
Fisher–Yates round, regardless of the actual draw values. -/
def timingShuffleByteEquiv (words : List Nat) (hwords : words.length = 255) :
    Fin 256 ≃ Byte :=
  (finCongr (byte_order_length words hwords).symm).trans
    (List.getEquivOfForallCountEqOne (byteOrder words)
      (fun candidate => by
        simpa only [byteOrder] using
          timing_shuffle_byte_candidate_once words hwords candidate))

/-- Any complete 1,025-round source shuffle merely relabels an entire
uniform table of independent noise observations. This is the exact finite
counting statement needed before connecting the OS entropy stream. -/
theorem source_shuffle_noise_event_card
    {Sample : Type*} [Fintype Sample] [DecidableEq Sample]
    [DecidableEq (Fin 1025 → Fin 256 → Sample)]
    [DecidableEq (Fin 1025 → Byte → Sample)]
    (roundWords : Fin 1025 → List Nat)
    (hwords : ∀ round, (roundWords round).length = 255)
    (event : Finset (Fin 1025 → Byte → Sample)) :
    ((Finset.univ.filter fun raw =>
      Cryptopals.NoisyTimingBudget.shuffleNoiseEquiv
        (fun round => timingShuffleByteEquiv (roundWords round) (hwords round))
        raw ∈ event).card) = event.card := by
  classical
  apply Finset.card_equiv
    (Cryptopals.NoisyTimingBudget.shuffleNoiseEquiv
      (fun round => timingShuffleByteEquiv (roundWords round) (hwords round)))
  intro raw
  simp

end Cryptopals.NoisyTiming
