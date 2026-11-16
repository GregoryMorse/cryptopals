import Timing32SourceHost
import TimingEntry

set_option autoImplicit false

/-! Transport the complete source-word law to the public-length client.
The failure set counts rejected source draws as well as any wrong or absent
result. Exact verification makes a wrong accepted result impossible, but
does not remove the no-answer or sampler-rejection events. -/
namespace Cryptopals.TimingProbabilityEntry
open FixedXor HMACTiming NoisyTiming NoisyTimingBudget
open MeasureTheory ProbabilityTheory
open scoped ENNReal

theorem early_accept_iff_equal (expected candidate : List Byte)
    (tagLength : expected.length = 20) :
    (candidate.length = 20 ∧ prefixLength expected candidate = 20) ↔ candidate = expected := by
  constructor
  · exact source_host_early_exact expected candidate tagLength
  · intro same
    subst candidate
    exact ⟨tagLength, (matching_prefix_length expected).trans tagLength⟩

theorem client_host_eq_source (verify : List Byte → Bool) (expected : List Byte)
    (tagLength : expected.length = 20) (table : SourceResidueTable)
    (early : Option (SourceStop × List Byte))
    (honest : ∀ candidate, verify candidate = true ↔ candidate = expected) :
    TimingEntry.hostDecision verify (sourceMedianScore table (sourceIdealPair expected)) 20
      (early.map Prod.snd) = sourceHostDecision expected table early := by
  have final : TimingEntry.decision verify (sourceMedianScore table (sourceIdealPair expected)) 20 =
      oneAttemptDecision expected (sourceMedianScore table (sourceIdealPair expected)) := by
    simpa only [tagLength] using TimingEntry.decision_agrees_with_verified_model
      verify (sourceMedianScore table (sourceIdealPair expected)) expected honest
  cases early with
  | none => exact final
  | some visit =>
    rcases visit with ⟨stop, candidate⟩
    have acceptance : verify candidate = true ↔
        candidate.length = 20 ∧ prefixLength expected candidate = 20 :=
      (honest candidate).trans (early_accept_iff_equal expected candidate tagLength).symm
    simp only [TimingEntry.hostDecision, Option.map_some, acceptance, final, sourceHostDecision]

theorem client_host_sound (verify : List Byte → Bool) (expected : List Byte)
    (table : SourceResidueTable) (early : Option (SourceStop × List Byte)) (answer : List Byte)
    (honest : ∀ candidate, verify candidate = true ↔ candidate = expected)
    (found : TimingEntry.hostDecision verify (sourceMedianScore table (sourceIdealPair expected)) 20
      (early.map Prod.snd) = some answer) : answer = expected :=
  TimingEntry.host_decision_sound verify _ 20 _ expected answer honest found

theorem client_good_table_complete (verify : List Byte → Bool) (expected : List Byte)
    (tagLength : expected.length = 20) (table : SourceResidueTable)
    (good : table ∉ sourceAnyBadCandidate) (early : Option (SourceStop × List Byte))
    (honest : ∀ candidate, verify candidate = true ↔ candidate = expected) :
    TimingEntry.hostDecision verify (sourceMedianScore table (sourceIdealPair expected)) 20
      (early.map Prod.snd) = some expected := by
  rw [client_host_eq_source verify expected tagLength table early honest]
  exact source_host_good_decision expected tagLength table good early

theorem bad_output_iff_none_or_wrong (output : Option (List Byte)) (expected : List Byte) :
    output ≠ some expected ↔ output = none ∨ ∃ answer, output = some answer ∧ answer ≠ expected := by
  cases output <;> simp

def wholeFailure {Ω : Type*} (words : SourceDraw → Ω → Nat) (verify : List Byte → Bool)
    (expected : List Byte) (early : Ω → Option (SourceStop × List Byte)) : Set Ω :=
  {ω | ω ∉ wideAcceptedTable words sourceWideBound ∨
    TimingEntry.hostDecision verify
      (sourceMedianScore (sourceWideResidues words ω) (sourceIdealPair expected)) 20
      ((early ω).map Prod.snd) ≠ some expected}

theorem whole_failure_eq_source {Ω : Type*} (words : SourceDraw → Ω → Nat)
    (verify : List Byte → Bool) (expected : List Byte) (tagLength : expected.length = 20)
    (early : Ω → Option (SourceStop × List Byte))
    (honest : ∀ candidate, verify candidate = true ↔ candidate = expected) :
    wholeFailure words verify expected early = sourceHostFailure words expected early := by
  ext ω
  simp only [wholeFailure, sourceHostFailure, Set.mem_ofPred_eq,
    client_host_eq_source verify expected tagLength _ _ honest]

theorem whole_failure_lt_2pow_128 {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P] (words : SourceDraw → Ω → Nat)
    (measurableWords : ∀ draw, Measurable (words draw))
    (independent : iIndepFun words P)
    (uniform : ∀ draw, HasLaw (words draw) (uniformOn (wideWordSpace : Set Nat)) P)
    (verify : List Byte → Bool) (expected : List Byte) (tagLength : expected.length = 20)
    (early : Ω → Option (SourceStop × List Byte))
    (honest : ∀ candidate, verify candidate = true ↔ candidate = expected) :
    P (wholeFailure words verify expected early) < (1 / 2 : ENNReal) ^ 128 := by
  rw [whole_failure_eq_source words verify expected tagLength early honest]
  exact source_host_failure_lt_2pow_128 P words measurableWords independent uniform expected tagLength early

theorem whole_failure_at_most_2pow_128 {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P] (words : SourceDraw → Ω → Nat)
    (measurableWords : ∀ draw, Measurable (words draw))
    (independent : iIndepFun words P)
    (uniform : ∀ draw, HasLaw (words draw) (uniformOn (wideWordSpace : Set Nat)) P)
    (verify : List Byte → Bool) (expected : List Byte) (tagLength : expected.length = 20)
    (early : Ω → Option (SourceStop × List Byte))
    (honest : ∀ candidate, verify candidate = true ↔ candidate = expected) :
    P (wholeFailure words verify expected early) ≤ (1 / 2 : ENNReal) ^ 128 :=
  le_of_lt (whole_failure_lt_2pow_128 P words measurableWords independent uniform
    verify expected tagLength early honest)

end Cryptopals.TimingProbabilityEntry
