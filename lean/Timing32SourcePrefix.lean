import Timing32SourceDistribution
import Timing32SourceCursors

/-! A rejected fixed-width draw on any actually consumed prefix is included
in the full-schedule rejection event. The latter was bounded below 2^-129;
this applies equally to early exact-tag returns and sampler exceptions. -/
namespace Cryptopals.NoisyTimingBudget

open MeasureTheory ProbabilityTheory
open scoped ENNReal

def sourcePrefixFailure {Ω : Type*}
    (words : SourceDraw → Ω → ℕ)
    (noiseUsed shuffleUsed : ℕ) : Set Ω :=
  {ω | (∃ draw : Fin 20992002,
      draw.val < noiseUsed ∧
      wideBelow (words (.inl draw) ω) (sourceWideBound (.inl draw)) = none) ∨
    (∃ draw : Fin 5227500,
      draw.val < shuffleUsed ∧
      wideBelow (words (.inr draw) ω) (sourceWideBound (.inr draw)) = none)}

theorem source_prefix_failure_subset_full
    {Ω : Type*} (words : SourceDraw → Ω → ℕ)
    (noiseUsed shuffleUsed : ℕ) :
    sourcePrefixFailure words noiseUsed shuffleUsed ⊆
      ⋃ draw, {ω | wideBelow (words draw ω)
        (sourceWideBound draw) = none} := by
  intro ω failure
  rcases failure with ⟨draw, _, reject⟩ | ⟨draw, _, reject⟩
  · exact Set.mem_iUnion.mpr ⟨.inl draw, reject⟩
  · exact Set.mem_iUnion.mpr ⟨.inr draw, reject⟩

/-- The source has one pass. Each completed paired response can cause an
early exact-tag return; otherwise it reaches the final verifier. -/
inductive SourceStop where
  | response (position : Fin 20) (round : Fin 1025)
      (slot : Fin 256) (control : Fin 2)
  | finalVerifier

def sourceNoiseUsed : SourceStop → ℕ
  | .response position round slot control =>
      2 * noiseQueryCursorAfterResponse position round slot control
  | .finalVerifier => 20992002

def sourceShuffleUsed : SourceStop → ℕ
  | .response position round _ _ =>
      shuffleCursorAfterRound position round
  | .finalVerifier => 5227500

theorem source_stop_cursors_within_cap (stop : SourceStop) :
    sourceNoiseUsed stop ≤ 20992002 ∧
    sourceShuffleUsed stop ≤ 5227500 ∧
    sourceNoiseUsed stop + sourceShuffleUsed stop ≤ 26219502 := by
  cases stop with
  | response position round slot control =>
    simp only [sourceNoiseUsed, sourceShuffleUsed]
    have noise := early_stop_noise_cursor_le_cap position round slot control
    have shuffle := early_stop_shuffle_cursor_le_cap position round
    omega
  | finalVerifier =>
    decide

/-- Even if a rejected word aborts in the middle of a shuffle or halfway
through jitter/outlier sampling, its consumed coordinates are a prefix of
the same full table and receive the same union bound. -/
theorem source_prefix_failure_lt_2pow_129
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (words : SourceDraw → Ω → ℕ)
    (uniform : ∀ draw, HasLaw (words draw)
      (uniformOn (wideWordSpace : Set ℕ)) P)
    (noiseUsed shuffleUsed : ℕ) :
    P (sourcePrefixFailure words noiseUsed shuffleUsed) <
      (1 / 2 : ENNReal) ^ 129 := by
  exact lt_of_le_of_lt
    (measure_mono (source_prefix_failure_subset_full words noiseUsed shuffleUsed))
    (source_sampler_rejection_lt_2pow_129 P words uniform)

theorem source_stop_sampler_failure_lt_2pow_129
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (words : SourceDraw → Ω → ℕ)
    (uniform : ∀ draw, HasLaw (words draw)
      (uniformOn (wideWordSpace : Set ℕ)) P)
    (stop : SourceStop) :
    P (sourcePrefixFailure words
      (sourceNoiseUsed stop) (sourceShuffleUsed stop)) <
      (1 / 2 : ENNReal) ^ 129 :=
  source_prefix_failure_lt_2pow_129 P words uniform _ _

end Cryptopals.NoisyTimingBudget
