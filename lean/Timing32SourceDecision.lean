import Timing32SourceMedian
import Timing32SourceSignal
import Mathlib.Probability.HasLaw

/-! The actual virtual prefix-timing law supplies the ideal signal assumed
by the source median theorem. Under every accepted, good residue table, the
one-pass mathematical decision recovers the exact tag. -/
namespace Cryptopals.NoisyTimingBudget

open Cryptopals.FixedXor Cryptopals.NoisyTiming
open MeasureTheory ProbabilityTheory
open scoped ENNReal

theorem source_good_virtual_tag_recovers
    (table : SourceResidueTable)
    (good : table ∉ sourceAnyBadCandidate)
    (expected : List Byte) (_tagLength : expected.length = 20) :
    oneAttemptDecision expected
      (sourceMedianScore table (sourceIdealPair expected)) =
        some expected ∧ cappedQueries 1025 1 20 = 10496001 := by
  apply source_good_tag_recovers table good expected
    (sourceIdealPair expected) 0
  · intro known correct suffix equation
    rw [equation]
    exact (source_ideal_pair_signal known suffix correct).1
  · intro known correct suffix equation candidate different
    rw [equation]
    exact (source_ideal_pair_signal known suffix correct).2
      candidate different

theorem source_virtual_failure_implies_bad_score
    (table : SourceResidueTable) (expected : List Byte)
    (tagLength : expected.length = 20)
    (failed : oneAttemptDecision expected
      (sourceMedianScore table (sourceIdealPair expected)) ≠ some expected) :
    table ∈ sourceAnyBadCandidate := by
  by_contra good
  exact failed (source_good_virtual_tag_recovers table good expected tagLength).1

def sourceWideResidues {Ω : Type*}
    (words : SourceDraw → Ω → ℕ) (ω : Ω) : SourceResidueTable :=
  fun draw => ⟨words draw ω % sourceWideBound draw,
    Nat.mod_lt _ (source_wide_bound_range draw).1⟩

/-- Failure of the mathematical one-pass execution: either the wide sampler
rejects a consumed draw (enlarged to the full schedule), or the verified
decision does not return the exact expected tag. -/
def sourceVirtualFailure {Ω : Type*}
    (words : SourceDraw → Ω → ℕ) (expected : List Byte) : Set Ω :=
  {ω | ω ∉ wideAcceptedTable words sourceWideBound ∨
    oneAttemptDecision expected
      (sourceMedianScore (sourceWideResidues words ω)
        (sourceIdealPair expected)) ≠ some expected}

theorem source_virtual_failure_subset_budget
    {Ω : Type*} (words : SourceDraw → Ω → ℕ)
    (expected : List Byte) (tagLength : expected.length = 20) :
    sourceVirtualFailure words expected ⊆
      (wideAcceptedTable words sourceWideBound ∩
        {ω | sourceWideResidues words ω ∈ sourceAnyBadCandidate}) ∪
        (⋃ draw, {ω | wideBelow (words draw ω)
          (sourceWideBound draw) = none}) := by
  intro ω failure
  rcases failure with rejected | failed
  · right
    have member : ω ∈ (wideAcceptedTable words sourceWideBound)ᶜ := rejected
    rw [source_wide_unaccepted_eq_rejection] at member
    exact member
  · by_cases accepted : ω ∈ wideAcceptedTable words sourceWideBound
    · left
      exact ⟨accepted, source_virtual_failure_implies_bad_score
        (sourceWideResidues words ω) expected tagLength failed⟩
    · right
      have member : ω ∈ (wideAcceptedTable words sourceWideBound)ᶜ := accepted
      rw [source_wide_unaccepted_eq_rejection] at member
      exact member

theorem source_virtual_failure_lt_2pow_128
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (words : SourceDraw → Ω → ℕ)
    (measurableWords : ∀ draw, Measurable (words draw))
    (independent : iIndepFun words P)
    (uniform : ∀ draw, HasLaw (words draw)
      (uniformOn (wideWordSpace : Set ℕ)) P)
    (expected : List Byte) (tagLength : expected.length = 20) :
    P (sourceVirtualFailure words expected) <
      (1 / 2 : ENNReal) ^ 128 := by
  exact source_wide_operational_failure_lt_2pow_128
    P words measurableWords independent uniform
    (sourceVirtualFailure words expected)
    (source_virtual_failure_subset_budget words expected tagLength)

end Cryptopals.NoisyTimingBudget
