import Timing32SourceCandidateUnion
import Timing32SourceDistribution

/-! Transfer the source-level score event from the ideal uniform residue
table to accepted 192-bit words. Rejection is counted separately. -/
namespace Cryptopals.NoisyTimingBudget

open MeasureTheory ProbabilityTheory
open scoped ENNReal

set_option maxRecDepth 2048

def sourceAnyBadCandidate : Set SourceResidueTable :=
  ⋃ index : SourceBadCandidateIndex, sourceBadCandidateEvent index

theorem source_any_bad_candidate_ennreal_lt_2pow_129 :
    uniformOn (Set.univ : Set SourceResidueTable) sourceAnyBadCandidate <
      (1 / 2 : ENNReal) ^ 129 := by
  apply (ENNReal.toReal_lt_toReal (by finiteness) (by finiteness)).1
  simpa [sourceAnyBadCandidate, Measure.real, ENNReal.toReal_pow] using
    source_any_bad_candidate_lt_2pow_129

theorem source_wide_accepted_bad_score_lt_2pow_129
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (words : SourceDraw → Ω → ℕ)
    (measurableWords : ∀ draw, Measurable (words draw))
    (independent : iIndepFun words P)
    (uniform : ∀ draw, HasLaw (words draw)
      (uniformOn (wideWordSpace : Set ℕ)) P) :
    P (wideAcceptedTable words sourceWideBound ∩
      {ω | (fun draw =>
        (⟨words draw ω % sourceWideBound draw,
          Nat.mod_lt _ (source_wide_bound_range draw).1⟩ :
          Fin (sourceWideBound draw))) ∈ sourceAnyBadCandidate}) <
      (1 / 2 : ENNReal) ^ 129 := by
  classical
  have bound := source_accepted_event_le_uniform P words
    measurableWords independent uniform sourceAnyBadCandidate.toFinset
  simp only [Set.mem_toFinset, Set.coe_toFinset] at bound
  calc
    _ ≤ uniformOn (Set.univ : Set SourceResidueTable)
          sourceAnyBadCandidate := bound
    _ < (1 / 2 : ENNReal) ^ 129 :=
      source_any_bad_candidate_ennreal_lt_2pow_129

/-- A full table fails acceptance exactly when one scheduled bounded draw
returns `none`. The source may stop earlier; counting the full table only
enlarges the failure event. -/
theorem source_wide_unaccepted_eq_rejection
    {Ω : Type*} (words : SourceDraw → Ω → ℕ) :
    (wideAcceptedTable words sourceWideBound)ᶜ =
      ⋃ draw, {ω | wideBelow (words draw ω)
        (sourceWideBound draw) = none} := by
  ext ω
  simp only [Set.mem_compl_iff, Set.mem_iUnion, Set.mem_ofPred_eq]
  change (¬∀ draw : SourceDraw,
    words draw ω < wideLimit (sourceWideBound draw)) ↔
    ∃ draw : SourceDraw,
      wideBelow (words draw ω) (sourceWideBound draw) = none
  simp only [not_forall]
  apply exists_congr
  intro draw
  simp [wideBelow]

theorem source_wide_score_or_rejection_lt_2pow_128
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (words : SourceDraw → Ω → ℕ)
    (measurableWords : ∀ draw, Measurable (words draw))
    (independent : iIndepFun words P)
    (uniform : ∀ draw, HasLaw (words draw)
      (uniformOn (wideWordSpace : Set ℕ)) P) :
    P ((wideAcceptedTable words sourceWideBound ∩
      {ω | (fun draw =>
        (⟨words draw ω % sourceWideBound draw,
          Nat.mod_lt _ (source_wide_bound_range draw).1⟩ :
          Fin (sourceWideBound draw))) ∈ sourceAnyBadCandidate}) ∪
      (⋃ draw, {ω | wideBelow (words draw ω)
        (sourceWideBound draw) = none})) <
      (1 / 2 : ENNReal) ^ 128 := by
  have hscore := source_wide_accepted_bad_score_lt_2pow_129
    P words measurableWords independent uniform
  have hrejection := source_sampler_rejection_lt_2pow_129 P words uniform
  have hsum : P (wideAcceptedTable words sourceWideBound ∩
        {ω | (fun draw =>
          (⟨words draw ω % sourceWideBound draw,
            Nat.mod_lt _ (source_wide_bound_range draw).1⟩ :
            Fin (sourceWideBound draw))) ∈ sourceAnyBadCandidate}) +
        P (⋃ draw, {ω | wideBelow (words draw ω)
          (sourceWideBound draw) = none}) <
        (1 / 2 : ENNReal) ^ 129 + (1 / 2 : ENNReal) ^ 129 := by
    apply (ENNReal.toReal_lt_toReal (by finiteness) (by finiteness)).1
    rw [ENNReal.toReal_add (by finiteness) (by finiteness),
      ENNReal.toReal_add (by finiteness) (by finiteness)]
    exact add_lt_add
      ((ENNReal.toReal_lt_toReal (by finiteness) (by finiteness)).2 hscore)
      ((ENNReal.toReal_lt_toReal (by finiteness) (by finiteness)).2 hrejection)
  calc
    _ ≤ P (wideAcceptedTable words sourceWideBound ∩
        {ω | (fun draw =>
          (⟨words draw ω % sourceWideBound draw,
            Nat.mod_lt _ (source_wide_bound_range draw).1⟩ :
            Fin (sourceWideBound draw))) ∈ sourceAnyBadCandidate}) +
        P (⋃ draw, {ω | wideBelow (words draw ω)
          (sourceWideBound draw) = none}) := measure_union_le _ _
    _ < (1 / 2 : ENNReal) ^ 129 + (1 / 2 : ENNReal) ^ 129 := hsum
    _ = (1 / 2 : ENNReal) ^ 128 := by
      rw [show (129 : ℕ) = 128 + 1 by decide, pow_succ]
      calc
        (1 / 2 : ENNReal) ^ 128 * (1 / 2) +
            (1 / 2 : ENNReal) ^ 128 * (1 / 2) =
            (1 / 2 : ENNReal) ^ 128 * ((1 / 2) + (1 / 2)) := by
          rw [mul_add]
        _ = (1 / 2 : ENNReal) ^ 128 := by
          rw [ENNReal.add_halves, mul_one]

/-- The remaining operational refinement has one explicit interface:
show that the host's wrong-answer or no-answer event lies in these two
source events. This theorem makes no claim about arbitrary HTTP timing. -/
theorem source_wide_operational_failure_lt_2pow_128
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (words : SourceDraw → Ω → ℕ)
    (measurableWords : ∀ draw, Measurable (words draw))
    (independent : iIndepFun words P)
    (uniform : ∀ draw, HasLaw (words draw)
      (uniformOn (wideWordSpace : Set ℕ)) P)
    (failure : Set Ω)
    (hFailure : failure ⊆
      (wideAcceptedTable words sourceWideBound ∩
        {ω | (fun draw =>
          (⟨words draw ω % sourceWideBound draw,
            Nat.mod_lt _ (source_wide_bound_range draw).1⟩ :
            Fin (sourceWideBound draw))) ∈ sourceAnyBadCandidate}) ∪
        (⋃ draw, {ω | wideBelow (words draw ω)
          (sourceWideBound draw) = none})) :
    P failure < (1 / 2 : ENNReal) ^ 128 := by
  exact lt_of_le_of_lt (measure_mono hFailure)
    (source_wide_score_or_rejection_lt_2pow_128
      P words measurableWords independent uniform)

end Cryptopals.NoisyTimingBudget
