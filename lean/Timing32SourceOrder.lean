import Timing32ShuffleUniform
import Timing32SourceShuffleNoise
import Timing32SourceProduct
import Mathlib.Data.BitVec

/-! Build the actual per-round Fisher–Yates order from the ideal source
residue coordinates and specialize the uniform-table relabeling law. -/
namespace Cryptopals.NoisyTimingBudget

open ProbabilityTheory Cryptopals.NoisyTiming Cryptopals.FixedXor

def sourceRoundWords (table : SourceResidueTable)
    (position : Fin 20) (round : Fin 1025) : List ℕ :=
  List.ofFn fun step : Fin 255 =>
    (table (.inr (shuffleDrawVisit ⟨⟨position, round⟩, step⟩))).val

theorem source_round_words_length (table : SourceResidueTable)
    (position : Fin 20) (round : Fin 1025) :
    (sourceRoundWords table position round).length = 255 := by
  simp only [sourceRoundWords, List.length_ofFn]

theorem source_round_word_bound (table : SourceResidueTable)
    (position : Fin 20) (round : Fin 1025) (step : Fin 255) :
    (table (.inr (shuffleDrawVisit ⟨⟨position, round⟩, step⟩))).val <
      256 - step.val := by
  have range :=
    (table (.inr (shuffleDrawVisit ⟨⟨position, round⟩, step⟩))).isLt
  simpa only [sourceWideBound, source_shuffle_bound_at] using range

def sourceRoundOrder (table : SourceResidueTable)
    (position : Fin 20) (round : Fin 1025) : Fin 256 ≃ Byte :=
  timingShuffleByteEquiv (sourceRoundWords table position round)
    (source_round_words_length table position round)

def sourcePositionOrders (table : SourceResidueTable)
    (position : Fin 20) : Fin 1025 → (Fin 256 ≃ Byte) :=
  fun round => sourceRoundOrder table position round

set_option linter.style.haveILetI false in
/-- Conditional on any realized source shuffle table, every candidate event
has exactly its ideal uniform-table probability. This does not assume the
shuffle itself is uniformly distributed over permutations. -/
theorem source_order_uniform_event
    {Sample : Type*} [Fintype Sample] [MeasurableSpace Sample]
    [MeasurableSingletonClass Sample]
    (table : SourceResidueTable) (position : Fin 20)
    (event : Finset (Fin 1025 → Byte → Sample)) :
    uniformOn (Set.univ : Set (Fin 1025 → Fin 256 → Sample))
      {raw | shuffleNoiseEquiv (sourcePositionOrders table position) raw ∈ event} =
    uniformOn (Set.univ : Set (Fin 1025 → Byte → Sample))
      (event : Set (Fin 1025 → Byte → Sample)) :=
  by
    letI : Fintype Byte :=
      Fintype.ofEquiv (Fin (2 ^ 8)) (BitVec.equivFin (m := 8)).symm.toEquiv
    exact shuffle_uniform_event (sourcePositionOrders table position) event

end Cryptopals.NoisyTimingBudget
