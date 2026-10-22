import Timing32SourceDecision
import Timing32SourcePrefix

/-! Model the host's two successful exits: an exact verifier response from
an in-loop candidate/control probe, or the final exact verifier after the
median scan. Every early branch is indexed by the certified source cursor. -/
namespace Cryptopals.NoisyTimingBudget

open Cryptopals.FixedXor Cryptopals.HMACTiming Cryptopals.NoisyTiming
open MeasureTheory ProbabilityTheory
open scoped ENNReal

def sourceHostDecision (expected : List Byte) (table : SourceResidueTable)
    (early : Option (SourceStop × List Byte)) : Option (List Byte) :=
  match early with
  | none => oneAttemptDecision expected
      (sourceMedianScore table (sourceIdealPair expected))
  | some (_, candidate) =>
      if candidate.length = 20 ∧ prefixLength expected candidate = 20 then
        some candidate
      else oneAttemptDecision expected
        (sourceMedianScore table (sourceIdealPair expected))

theorem source_host_early_exact (expected candidate : List Byte)
    (tagLength : expected.length = 20)
    (accepted : candidate.length = 20 ∧
      prefixLength expected candidate = 20) :
    candidate = expected := by
  have sameLength : expected.length = candidate.length :=
    tagLength.trans accepted.1.symm
  exact ((full_prefix_iff_equal expected candidate sameLength).mp
    (by simpa only [tagLength] using accepted.2)).symm

theorem source_host_decision_sound (expected : List Byte)
    (tagLength : expected.length = 20)
    (table : SourceResidueTable) (early : Option (SourceStop × List Byte))
    (answer : List Byte)
    (accepted : sourceHostDecision expected table early = some answer) :
    answer = expected := by
  cases early with
  | none =>
      exact one_attempt_sound expected _ answer accepted
  | some visit =>
      rcases visit with ⟨stop, candidate⟩
      by_cases earlyAccepted : candidate.length = 20 ∧
          prefixLength expected candidate = 20
      · simp only [sourceHostDecision, earlyAccepted] at accepted
        have answerEq : answer = candidate := Option.some.inj accepted.symm
        exact answerEq.trans
          (source_host_early_exact expected candidate tagLength earlyAccepted)
      · simp only [sourceHostDecision, earlyAccepted, ↓reduceIte] at accepted
        exact one_attempt_sound expected _ answer accepted

theorem source_host_good_decision (expected : List Byte)
    (tagLength : expected.length = 20)
    (table : SourceResidueTable) (good : table ∉ sourceAnyBadCandidate)
    (early : Option (SourceStop × List Byte)) :
    sourceHostDecision expected table early = some expected := by
  have final := (source_good_virtual_tag_recovers table good expected tagLength).1
  cases early with
  | none => exact final
  | some visit =>
      rcases visit with ⟨stop, candidate⟩
      by_cases earlyAccepted : candidate.length = 20 ∧
          prefixLength expected candidate = 20
      · simp only [sourceHostDecision, earlyAccepted]
        exact congrArg some
          (source_host_early_exact expected candidate tagLength earlyAccepted)
      · simpa [sourceHostDecision, earlyAccepted] using final

def sourceHostFailure {Ω : Type*}
    (words : SourceDraw → Ω → ℕ)
    (expected : List Byte)
    (early : Ω → Option (SourceStop × List Byte)) : Set Ω :=
  {ω | ω ∉ wideAcceptedTable words sourceWideBound ∨
    sourceHostDecision expected (sourceWideResidues words ω) (early ω) ≠
      some expected}

theorem source_host_failure_subset_virtual
    {Ω : Type*} (words : SourceDraw → Ω → ℕ)
    (expected : List Byte) (tagLength : expected.length = 20)
    (early : Ω → Option (SourceStop × List Byte)) :
    sourceHostFailure words expected early ⊆
      sourceVirtualFailure words expected := by
  intro ω failed
  rcases failed with rejected | missed
  · exact Or.inl rejected
  · right
    intro finalSuccess
    have goodHost : sourceHostDecision expected
        (sourceWideResidues words ω) (early ω) = some expected := by
      cases h : early ω with
      | none => simpa [sourceHostDecision, h] using finalSuccess
      | some visit =>
          rcases visit with ⟨stop, candidate⟩
          by_cases accepted : candidate.length = 20 ∧
              prefixLength expected candidate = 20
          · simp only [sourceHostDecision, accepted]
            exact congrArg some
              (source_host_early_exact expected candidate tagLength accepted)
          · simpa [sourceHostDecision, h, accepted] using finalSuccess
    exact missed goodHost

theorem source_host_failure_lt_2pow_128
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (words : SourceDraw → Ω → ℕ)
    (measurableWords : ∀ draw, Measurable (words draw))
    (independent : iIndepFun words P)
    (uniform : ∀ draw, HasLaw (words draw)
      (uniformOn (wideWordSpace : Set ℕ)) P)
    (expected : List Byte) (tagLength : expected.length = 20)
    (early : Ω → Option (SourceStop × List Byte)) :
    P (sourceHostFailure words expected early) <
      (1 / 2 : ENNReal) ^ 128 := by
  exact lt_of_le_of_lt
    (measure_mono (source_host_failure_subset_virtual
      words expected tagLength early))
    (source_virtual_failure_lt_2pow_128
      P words measurableWords independent uniform expected tagLength)

end Cryptopals.NoisyTimingBudget
