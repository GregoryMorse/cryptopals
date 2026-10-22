import Timing32SourceCursors
import Timing32WideProduct
import Mathlib.Probability.HasLaw

/-! Instantiation of the certified Challenge 32 sampler laws at every
source-shaped noise and Fisher–Yates draw. Independent uniform OS words
remain an explicit premise. -/
namespace Cryptopals.NoisyTimingBudget

open Finset MeasureTheory ProbabilityTheory
open scoped ENNReal

abbrev SourceDraw := Fin 20992002 ⊕ Fin 5227500

/-- Every accepted finite event of the actual configured 8,001/19/jitter
and descending shuffle-bound table is dominated by its ideal uniform
residue-table probability. -/
theorem source_accepted_event_le_uniform
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (words : SourceDraw → Ω → ℕ)
    (measurableWords : ∀ draw, Measurable (words draw))
    (independent : iIndepFun words P)
    (uniform : ∀ draw, HasLaw (words draw)
      (uniformOn (wideWordSpace : Set ℕ)) P)
    (event : Finset (∀ draw, Fin (sourceWideBound draw))) :
    P (wideAcceptedTable words sourceWideBound ∩
      {ω | (fun draw =>
        (⟨words draw ω % sourceWideBound draw,
          Nat.mod_lt _ (source_wide_bound_range draw).1⟩ :
          Fin (sourceWideBound draw))) ∈ event}) ≤
      uniformOn (Set.univ : Set (∀ draw, Fin (sourceWideBound draw)))
        (event : Set (∀ draw, Fin (sourceWideBound draw))) := by
  exact wide_accepted_table_event_le_uniform P words sourceWideBound
    measurableWords independent uniform
    (fun draw => (source_wide_bound_range draw).1)
    (fun draw => (source_wide_bound_range draw).2) event

/-- The source sampler's no-answer branch is exactly one of the
full-schedule rejection events. Its union counts even draws on branches
the host would skip after early successful verification. -/
theorem source_sampler_rejection_bound
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (words : SourceDraw → Ω → ℕ)
    (uniform : ∀ draw, HasLaw (words draw)
      (uniformOn (wideWordSpace : Set ℕ)) P) :
    P (⋃ draw, {ω | wideBelow (words draw ω)
      (sourceWideBound draw) = none}) ≤
      26219502 * (1 / 2 : ENNReal) ^ 179 := by
  have cell (draw : SourceDraw) :
      P {ω | wideBelow (words draw ω) (sourceWideBound draw) = none} ≤
        (1 / 2 : ENNReal) ^ 179 := by
    have event : {ω | wideBelow (words draw ω)
        (sourceWideBound draw) = none} =
        {ω | ¬ words draw ω < wideLimit (sourceWideBound draw)} := by
      ext ω
      simp [wideBelow]
    rw [event]
    have law : P {ω | ¬ words draw ω < wideLimit (sourceWideBound draw)} =
        uniformOn (wideWordSpace : Set ℕ)
          {word : ℕ | ¬ word < wideLimit (sourceWideBound draw)} := by
      exact (uniform draw).measure_eq (p := fun word : ℕ =>
        ¬ word < wideLimit (sourceWideBound draw)) (by measurability)
    rw [law]
    exact wide_uniform_rejection_bound (sourceWideBound draw)
      (source_wide_bound_range draw).1
      (source_wide_bound_range draw).2
  calc
    P (⋃ draw, {ω | wideBelow (words draw ω)
        (sourceWideBound draw) = none}) ≤
        ∑ draw : SourceDraw,
          P {ω | wideBelow (words draw ω)
            (sourceWideBound draw) = none} := measure_iUnion_fintype_le _ _
    _ ≤ ∑ _draw : SourceDraw, (1 / 2 : ENNReal) ^ 179 := by
      apply Finset.sum_le_sum
      intro draw _
      exact cell draw
    _ = 26219502 * (1 / 2 : ENNReal) ^ 179 := by
      simp

theorem source_sampler_rejection_lt_2pow_129
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (words : SourceDraw → Ω → ℕ)
    (uniform : ∀ draw, HasLaw (words draw)
      (uniformOn (wideWordSpace : Set ℕ)) P) :
    P (⋃ draw, {ω | wideBelow (words draw ω)
      (sourceWideBound draw) = none}) <
      (1 / 2 : ENNReal) ^ 129 := by
  have union := source_sampler_rejection_bound P words uniform
  have numeric : (26219502 : ENNReal) * (1 / 2 : ENNReal) ^ 179 <
      (1 / 2 : ENNReal) ^ 129 := by
    apply (ENNReal.toReal_lt_toReal (by finiteness) (by finiteness)).1
    norm_num [ENNReal.toReal_mul, ENNReal.toReal_pow]
  exact lt_of_le_of_lt union numeric

end Cryptopals.NoisyTimingBudget
