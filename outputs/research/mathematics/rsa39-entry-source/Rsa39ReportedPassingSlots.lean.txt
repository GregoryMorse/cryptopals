import Rsa39ReportedWitnessRun

/-!
The event bridge for a false RSA prime report. Every reported factor has a
single candidate slot with eighty actually selected, passing source sampler
calls. The statistical union over candidate slots is a separate theorem.
-/

namespace Cryptopals.Rsa39ReportedPassingSlots

open Cryptopals.Rsa39ReportedWitnessRun
open Cryptopals.Rsa39SlotSelector
open Cryptopals.Rsa39SamplerCallSchedule
open Cryptopals.Rsa39ScheduledTrace
open Cryptopals.Rsa39SourceCursor
open Cryptopals.Rsa39MillerRabinSource
open Cryptopals.Rsa39CandidateController
open Cryptopals.Rsa39KeyController
open Cryptopals.Rsa39AdaptiveCursorTrace
open Cryptopals.Rsa39ObservedAbort

def PassingSlot {Ω : Type*} (bytes : Nat → Ω → Fin 256)
    (round : RoundIndex) (side : SideIndex)
    (trial : CandidateIndex) (word : Nat)
    (ordinal : Fin 80) (ω : Ω) : Prop :=
  ∃ choice : SlotChoice,
    selectedSlot witnessPass bytes
      (.inl (round, side, trial, ⟨ordinal.val + 1, by omega⟩)) ω =
        some choice ∧
    choice.2.2.toCallSpec = witnessSpec (candidateWord word) ∧
    ∃ value : Nat,
      (sampleLoop (candidateWord word - 3) 128
        (fun index => bytes index ω) 256 choice.2.1.val).1 =
          some value ∧
      witnessPass (candidateWord word) (2 + value) = true

def PassingRun {Ω : Type*} (bytes : Nat → Ω → Fin 256)
    (round : RoundIndex) (side : SideIndex)
    (trial : CandidateIndex) (word : Nat) (ω : Ω) : Prop :=
  ∀ ordinal : Fin 80,
    PassingSlot bytes round side trial word ordinal ω

def PassingPrefix {Ω : Type*} (bytes : Nat → Ω → Fin 256)
    (round : RoundIndex) (side : SideIndex)
    (trial : CandidateIndex) (word count : Nat) (ω : Ω) : Prop :=
  ∀ ordinal : Fin 80, ordinal.val < count →
    PassingSlot bytes round side trial word ordinal ω

theorem passingPrefix_zero {Ω : Type*}
    (bytes : Nat → Ω → Fin 256) (round : RoundIndex)
    (side : SideIndex) (trial : CandidateIndex) (word : Nat)
    (ω : Ω) :
    PassingPrefix bytes round side trial word 0 ω := by
  intro ordinal hLess
  omega

theorem passingPrefix_succ {Ω : Type*}
    (bytes : Nat → Ω → Fin 256) (round : RoundIndex)
    (side : SideIndex) (trial : CandidateIndex) (word k : Nat)
    (hk : k < 80) (ω : Ω) :
    PassingPrefix bytes round side trial word (k + 1) ω ↔
      PassingPrefix bytes round side trial word k ω ∧
        PassingSlot bytes round side trial word ⟨k, hk⟩ ω := by
  constructor
  · intro hPrefix
    constructor
    · intro ordinal hLess
      exact hPrefix ordinal (by omega)
    · exact hPrefix ⟨k, hk⟩ (by simp)
  · rintro ⟨hPrefix, hCurrent⟩ ordinal hLess
    by_cases hEqual : ordinal.val = k
    · have hOrdinal : ordinal = ⟨k, hk⟩ := Fin.ext hEqual
      simpa only [hOrdinal] using hCurrent
    · exact hPrefix ordinal (by omega)

theorem passingRun_iff_prefix_eighty {Ω : Type*}
    (bytes : Nat → Ω → Fin 256) (round : RoundIndex)
    (side : SideIndex) (trial : CandidateIndex) (word : Nat)
    (ω : Ω) :
    PassingRun bytes round side trial word ω ↔
      PassingPrefix bytes round side trial word 80 ω := by
  simp only [PassingRun, PassingPrefix]
  constructor
  · intro hRun ordinal _
    exact hRun ordinal
  · intro hPrefix ordinal
    exact hPrefix ordinal ordinal.isLt

def FalsePrimeReport {Ω : Type*} (bytes : Nat → Ω → Fin 256)
    (final : Nat) (ω : Ω) : Prop :=
  ∃ firstWord secondWord : Nat,
    keyPhaseAt witnessPass
      (runStateAt witnessPass
        (fun index => bytes index ω) final).answers =
          .found firstWord secondWord ∧
    (¬Nat.Prime (candidateWord firstWord) ∨
      ¬Nat.Prime (candidateWord secondWord))

theorem found_first_passing_run
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (final firstWord secondWord : Nat)
    (hFound : keyPhaseAt witnessPass
      (runStateAt witnessPass
        (fun index => bytes index ω) final).answers =
          .found firstWord secondWord) :
    ∃ round : RoundIndex, ∃ trial : CandidateIndex,
      PassingRun bytes round ⟨0, by decide⟩ trial firstWord ω := by
  obtain ⟨round, trial, _, values, _, hSlots, _⟩ :=
    found_first_eighty_selected_slots bytes ω final
      firstWord secondWord hFound
  refine ⟨round, trial, ?_⟩
  intro ordinal
  obtain ⟨choice, hSelected, _, _, hSpec, hSample, hPass⟩ :=
    hSlots ordinal
  exact ⟨choice, hSelected, hSpec, _, hSample, hPass⟩

theorem found_second_passing_run
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (final firstWord secondWord : Nat)
    (hFound : keyPhaseAt witnessPass
      (runStateAt witnessPass
        (fun index => bytes index ω) final).answers =
          .found firstWord secondWord) :
    ∃ round : RoundIndex, ∃ trial : CandidateIndex,
      PassingRun bytes round ⟨1, by decide⟩ trial secondWord ω := by
  obtain ⟨round, trial, _, _, values, _, _, hSlots, _⟩ :=
    found_second_eighty_selected_slots bytes ω final
      firstWord secondWord hFound
  refine ⟨round, trial, ?_⟩
  intro ordinal
  obtain ⟨choice, hSelected, _, _, hSpec, hSample, hPass⟩ :=
    hSlots ordinal
  exact ⟨choice, hSelected, hSpec, _, hSample, hPass⟩

/-- A false-prime report cannot bypass the eighty real passing calls for
whichever reported factor is composite. -/
theorem false_prime_report_has_passing_run
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (final : Nat) (hFalse : FalsePrimeReport bytes final ω) :
    (∃ round : RoundIndex, ∃ trial : CandidateIndex,
      ∃ word : Nat,
        ¬Nat.Prime (candidateWord word) ∧
        PassingRun bytes round ⟨0, by decide⟩ trial word ω) ∨
    (∃ round : RoundIndex, ∃ trial : CandidateIndex,
      ∃ word : Nat,
        ¬Nat.Prime (candidateWord word) ∧
        PassingRun bytes round ⟨1, by decide⟩ trial word ω) := by
  obtain ⟨firstWord, secondWord, hFound, hComposite⟩ := hFalse
  rcases hComposite with hFirst | hSecond
  · obtain ⟨round, trial, hRun⟩ :=
      found_first_passing_run bytes ω final firstWord secondWord hFound
    exact Or.inl ⟨round, trial, firstWord, hFirst, hRun⟩
  · obtain ⟨round, trial, hRun⟩ :=
      found_second_passing_run bytes ω final firstWord secondWord hFound
    exact Or.inr ⟨round, trial, secondWord, hSecond, hRun⟩

end Cryptopals.Rsa39ReportedPassingSlots
