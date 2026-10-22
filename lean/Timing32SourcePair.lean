import Timing32SourceDistribution
import Timing32FiniteTail

/-! Connect the source's fixed bounded-draw coordinates to the exact
one-pair jitter/outlier sample space. This is a deterministic bridge; the
independent 1,025-pair law remains a separate obligation. -/
namespace Cryptopals.NoisyTimingBudget

open Finset

abbrev SourceResidueTable := ∀ draw : SourceDraw, Fin (sourceWideBound draw)

def sourceJitter (table : SourceResidueTable) (query : Fin 10496001) : Fin 8001 :=
  (table (.inl (noiseDrawVisit ⟨query, ⟨0, by decide⟩⟩))).cast
    (source_noise_jitter_bound query)

def sourceOutlier (table : SourceResidueTable) (query : Fin 10496001) : Fin 19 :=
  (table (.inl (noiseDrawVisit ⟨query, ⟨1, by decide⟩⟩))).cast
    (source_noise_outlier_bound query)

def sourceQuery (position : Fin 20) (round : Fin 1025)
    (slot : Fin 256) (control : Fin 2) : Fin 10496001 :=
  ⟨pairedQueryOrdinal position round slot control,
    by have := paired_query_ordinal_lt position round slot control; omega⟩

/-- Distinct position/round/slot/side observations never reuse a noise
query, even though the final verifier adds one more query to the budget. -/
theorem source_query_injective
    (p₁ p₂ : Fin 20) (r₁ r₂ : Fin 1025)
    (s₁ s₂ : Fin 256) (c₁ c₂ : Fin 2)
    (equal : sourceQuery p₁ r₁ s₁ c₁ = sourceQuery p₂ r₂ s₂ c₂) :
    p₁ = p₂ ∧ r₁ = r₂ ∧ s₁ = s₂ ∧ c₁ = c₂ := by
  have ord : pairedQueryOrdinal p₁ r₁ s₁ c₁ =
      pairedQueryOrdinal p₂ r₂ s₂ c₂ := congrArg Fin.val equal
  have h₁ := c₁.isLt
  have h₂ := c₂.isLt
  have pairEq : pairOrdinal p₁ r₁ s₁ = pairOrdinal p₂ r₂ s₂ := by
    unfold pairedQueryOrdinal at ord
    omega
  have controlEq : c₁ = c₂ := Fin.ext (by
    unfold pairedQueryOrdinal at ord
    omega)
  rcases pair_ordinal_injective p₁ p₂ r₁ r₂ s₁ s₂ pairEq with
    ⟨positionEq, roundEq, slotEq⟩
  exact ⟨positionEq, roundEq, slotEq, controlEq⟩

theorem source_noise_coordinate_injective
    (q₁ q₂ : Fin 10496001) (w₁ w₂ : Fin 2)
    (equal : noiseDrawVisit ⟨q₁, w₁⟩ = noiseDrawVisit ⟨q₂, w₂⟩) :
    q₁ = q₂ ∧ w₁ = w₂ := by
  have same := noiseDrawVisitEquiv.injective equal
  exact ⟨congrArg Prod.fst same, congrArg Prod.snd same⟩

def sourceMeasurementNoise (table : SourceResidueTable)
    (query : Fin 10496001) : ℤ :=
  (sourceJitter table query).val - 4000 +
    outlierValue (sourceOutlier table query).val + 3 * (query.val + 1)

def sourcePairSample (table : SourceResidueTable)
    (position : Fin 20) (round : Fin 1025) (slot : Fin 256) :
    (ℕ × ℕ) × (Σ _ : ℕ, ℕ) :=
  let candidate := sourceQuery position round slot ⟨0, by decide⟩
  let control := sourceQuery position round slot ⟨1, by decide⟩
  ⟨⟨(sourceOutlier table candidate).val,
      (sourceOutlier table control).val⟩,
    ⟨(sourceJitter table candidate).val,
      (sourceJitter table control).val⟩⟩

def sourcePairNoise (table : SourceResidueTable)
    (position : Fin 20) (round : Fin 1025) (slot : Fin 256) : ℤ :=
  let sample := sourcePairSample table position round slot
  pairedNoise ((sample.2.1 : ℤ) - 4000)
    ((sample.2.2 : ℤ) - 4000)
    (outlierValue sample.1.1) (outlierValue sample.1.2)

/-- The actual increment-before-use noise counter contributes exactly -3
to every candidate-minus-control observation. -/
theorem source_measurement_pair_eq (table : SourceResidueTable)
    (position : Fin 20) (round : Fin 1025) (slot : Fin 256) :
    sourceMeasurementNoise table
        (sourceQuery position round slot ⟨0, by decide⟩) -
      sourceMeasurementNoise table
        (sourceQuery position round slot ⟨1, by decide⟩) =
      sourcePairNoise table position round slot := by
  unfold sourceMeasurementNoise sourcePairNoise sourcePairSample pairedNoise sourceQuery
  simp only
  have adjacent :
      pairedQueryOrdinal position round slot ⟨1, by decide⟩ =
        pairedQueryOrdinal position round slot ⟨0, by decide⟩ + 1 := by
    simp [pairedQueryOrdinal]
  omega

/-- The finite sample has the same outlier-then-jitter coordinate order as
`Timing32FiniteTail`; its four components are disjoint bounded draws. -/
theorem source_pair_sample_in_space (table : SourceResidueTable)
    (position : Fin 20) (round : Fin 1025) (slot : Fin 256) :
    sourcePairSample table position round slot ∈ timingPairSpace := by
  simp [sourcePairSample, timingPairSpace, outlierPairSpace, jitterPairSpace]

theorem source_pair_lower_iff (table : SourceResidueTable)
    (position : Fin 20) (round : Fin 1025) (slot : Fin 256) :
    sourcePairNoise table position round slot ≤ -2500 ↔
      sourcePairSample table position round slot ∈ lowerTailEvent := by
  simp only [lowerTailEvent, mem_filter,
    source_pair_sample_in_space, true_and, sourcePairNoise]

theorem source_pair_upper_iff (table : SourceResidueTable)
    (position : Fin 20) (round : Fin 1025) (slot : Fin 256) :
    2500 ≤ sourcePairNoise table position round slot ↔
      sourcePairSample table position round slot ∈ upperTailEvent := by
  simp only [upperTailEvent, mem_filter,
    source_pair_sample_in_space, true_and, sourcePairNoise]

end Cryptopals.NoisyTimingBudget
