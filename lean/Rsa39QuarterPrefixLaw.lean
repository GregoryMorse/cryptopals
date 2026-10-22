import Rsa39QuarterSelected
import Rsa39OptionalWitness
import Rsa39WitnessPrefixTail

/-!
The adaptive 80-witness event for one candidate slot chooses its actual
source sampler specification, including the past-selected modulus. The
quarter-bound subtype prevents a union over possible modulus values.
-/

namespace Cryptopals.Rsa39QuarterPrefixLaw

open Cryptopals.Rsa39QuarterSelected
open Cryptopals.Rsa39PassingPrefixCausal
open Cryptopals.Rsa39SlotSelector
open Cryptopals.Rsa39ScheduledTrace
open Cryptopals.Rsa39SamplerCallSchedule
open Cryptopals.Rsa39MillerRabinSource
open Cryptopals.Rsa39SourceCursor
open Cryptopals.Rsa39OptionalWitness
open Cryptopals.Rsa39WitnessPrefixTail
open Cryptopals.Rsa39FreshOffset
open MeasureTheory ProbabilityTheory

noncomputable def selectedQuarterSlotAt {Ω : Type*}
    (bytes : Nat → Ω → Fin 256)
    (round : RoundIndex) (side : SideIndex)
    (trial : CandidateIndex) (k : Nat) (ω : Ω) :
    Option QuarterChoice :=
  if hk : k < 80 then
    selectedQuarterSlot bytes round side trial ⟨k, hk⟩ ω
  else none

theorem quarterPrefix_zero {Ω : Type*}
    (bytes : Nat → Ω → Fin 256)
    (round : RoundIndex) (side : SideIndex)
    (trial : CandidateIndex) (ω : Ω) :
    QuarterPassingPrefix bytes round side trial 0 ω := by
  intro ordinal hLess
  omega

theorem quarterPrefix_succ {Ω : Type*}
    (bytes : Nat → Ω → Fin 256)
    (round : RoundIndex) (side : SideIndex)
    (trial : CandidateIndex) (k : Nat) (hk : k < 80) (ω : Ω) :
    QuarterPassingPrefix bytes round side trial (k + 1) ω ↔
      QuarterPassingPrefix bytes round side trial k ω ∧
        QuarterPassingSlot bytes round side trial ⟨k, hk⟩ ω := by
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

theorem quarterPassingSlot_causal
    {Ω : Type*} (bytes : Nat → Ω → Fin 256)
    (first second : Ω)
    (round : RoundIndex) (side : SideIndex)
    (trial : CandidateIndex)
    (earlier later : Fin 80) (hOrdinal : earlier.val < later.val)
    (currentChoice : QuarterChoice)
    (hCurrent : selectedQuarterSlot bytes round side trial
      later first = some currentChoice)
    (hEarlier : QuarterPassingSlot bytes round side trial
      earlier first)
    (hBytes : ∀ index < currentChoice.val.2.1.val,
      bytes index first = bytes index second) :
    QuarterPassingSlot bytes round side trial earlier second := by
  obtain ⟨previousChoice, hPrevious, value,
    hSample, hPass⟩ := hEarlier
  have hPreviousSource := selectedQuarterSlot_source bytes round
    side trial earlier first previousChoice hPrevious
  have hCurrentSource := selectedQuarterSlot_source bytes round
    side trial later first currentChoice hCurrent
  obtain ⟨hPreviousSecond, hSampleSecond⟩ :=
    earlier_selected_sample_causal bytes first second round side
      trial earlier later hOrdinal previousChoice.val
      currentChoice.val value hPreviousSource hCurrentSource hSample
      hBytes
  refine ⟨previousChoice, ?_, value, hSampleSecond, hPass⟩
  have hSelected := selectedQuarterSlot_of_selected bytes round
    side trial earlier second previousChoice.val previousChoice.property
    hPreviousSecond
  simpa only [Subtype.eta] using hSelected

theorem quarterPrefix_causal
    {Ω : Type*} (bytes : Nat → Ω → Fin 256)
    (first second : Ω)
    (round : RoundIndex) (side : SideIndex)
    (trial : CandidateIndex)
    (current : Fin 80) (choice : QuarterChoice)
    (hCurrent : selectedQuarterSlot bytes round side trial
      current first = some choice)
    (hPrefix : QuarterPassingPrefix bytes round side trial
      current.val first)
    (hBytes : ∀ index < choice.val.2.1.val,
      bytes index first = bytes index second) :
    QuarterPassingPrefix bytes round side trial current.val second := by
  intro earlier hOrdinal
  exact quarterPassingSlot_causal bytes first second round side trial
    earlier current hOrdinal choice hCurrent (hPrefix earlier hOrdinal)
    hBytes

theorem selected_quarterPrefix_fiber_is_prefix
    {Ω : Type*} [MeasurableSpace Ω]
    (bytes : Nat → Ω → Fin 256)
    (round : RoundIndex) (side : SideIndex)
    (trial : CandidateIndex)
    (current : Fin 80) (choice : QuarterChoice) :
    ∃ pastEvent : Set (Finset.range choice.val.2.1.val → Fin 256),
      MeasurableSet pastEvent ∧
      ({ω | selectedQuarterSlot bytes round side trial
          current ω = some choice} ∩
        {ω | QuarterPassingPrefix bytes round side trial
          current.val ω}) =
        pastBytes bytes choice.val.2.1.val ⁻¹' pastEvent := by
  let event : Set Ω :=
    {ω | selectedQuarterSlot bytes round side trial
      current ω = some choice} ∩
      {ω | QuarterPassingPrefix bytes round side trial current.val ω}
  let pastEvent : Set (Finset.range choice.val.2.1.val → Fin 256) :=
    {prior | ∃ ω,
      pastBytes bytes choice.val.2.1.val ω = prior ∧ ω ∈ event}
  refine ⟨pastEvent, (Set.toFinite _).measurableSet, ?_⟩
  change event = pastBytes bytes choice.val.2.1.val ⁻¹' pastEvent
  ext ω
  constructor
  · intro hEvent
    exact ⟨ω, rfl, hEvent⟩
  · rintro ⟨witness, hPast, hEvent⟩
    have hBytes : ∀ index < choice.val.2.1.val,
        bytes index witness = bytes index ω := by
      intro index hIndex
      have hMember : index ∈ Finset.range choice.val.2.1.val :=
        Finset.mem_range.mpr hIndex
      have hSame := congrArg
        (fun prior => prior ⟨index, hMember⟩) hPast
      simpa only [pastBytes] using hSame
    have hSource := selectedQuarterSlot_source bytes round side trial
      current witness choice hEvent.1
    have hSourceSecond := selected_slot_causal bytes witness ω
      (.inl (round, side, trial,
        ⟨current.val + 1, by omega⟩)) choice.val hSource hBytes
    have hSelected := selectedQuarterSlot_of_selected bytes round
      side trial current ω choice.val choice.property hSourceSecond
    have hSelected' : selectedQuarterSlot bytes round side trial
        current ω = some choice := by
      simpa only [Subtype.eta] using hSelected
    exact ⟨hSelected',
      quarterPrefix_causal bytes witness ω round side trial current
        choice hEvent.1 hEvent.2 hBytes⟩

theorem quarterPrefix_next_event
    {Ω : Type*} (bytes : Nat → Ω → Fin 256)
    (round : RoundIndex) (side : SideIndex)
    (trial : CandidateIndex) (k : Nat) (hk : k < 80) :
    {ω | QuarterPassingPrefix bytes round side trial (k + 1) ω} =
      ⋃ choice : QuarterChoice,
        ({ω | selectedQuarterSlotAt bytes round side trial k ω =
            some choice} ∩
          {ω | QuarterPassingPrefix bytes round side trial k ω}) ∩
        {ω | ∃ value : Nat,
          (sampleLoop choice.val.2.2.toCallSpec.bound
            choice.val.2.2.toCallSpec.width
            (fun index => bytes index ω) 256
            choice.val.2.1.val).1 = some value ∧
          witnessPass (choice.val.2.2.toCallSpec.bound + 3)
            (2 + value) = true} := by
  ext ω
  rw [Set.mem_ofPred_eq, quarterPrefix_succ bytes round side
    trial k hk ω]
  simp only [QuarterPassingSlot, Set.mem_iUnion, Set.mem_inter_iff,
    Set.mem_ofPred_eq]
  constructor
  · rintro ⟨hPrefix, choice, hSelected, value, hSample, hPass⟩
    have hAt : selectedQuarterSlotAt bytes round side trial
        k ω = some choice := by
      simpa only [selectedQuarterSlotAt, dite_eq_left hk]
        using hSelected
    exact ⟨choice, ⟨hAt, hPrefix⟩, value, hSample, hPass⟩
  · rintro ⟨choice, ⟨hSelected, hPrefix⟩,
      value, hSample, hPass⟩
    refine ⟨hPrefix, choice, ?_, value, hSample, hPass⟩
    simpa only [selectedQuarterSlotAt, dite_eq_left hk]
      using hSelected

/-- For one fixed candidate slot, the modulus is selected from earlier OS
bytes. Mixing over that finite, prefix-selected modulus costs no extra
factor: all eighty passing calls together have probability `≤2^-160`. -/
theorem quarterPrefix_eighty_probability
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256)
    (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (hUniform : ∀ index,
      HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (round : RoundIndex) (side : SideIndex)
    (trial : CandidateIndex) :
    P.real {ω | QuarterPassingPrefix bytes round side trial 80 ω} ≤
      (1 : ℝ) / 2^160 := by
  classical
  let position : QuarterChoice → Nat :=
    fun choice => choice.val.2.1.val
  let modulus : QuarterChoice → Nat :=
    fun choice => choice.val.2.2.toCallSpec.bound + 3
  let width : QuarterChoice → Nat :=
    fun choice => choice.val.2.2.toCallSpec.width
  let H : QuarterChoice → Nat :=
    fun choice => (finiteHM choice.val.2.2).1
  let M : QuarterChoice → Nat :=
    fun choice => (finiteHM choice.val.2.2).2
  have hStep : ∀ k < 80,
      P.real {ω | QuarterPassingPrefix bytes round side trial
        (k + 1) ω} ≤
        ((1 : ℝ) / 4) *
          P.real {ω | QuarterPassingPrefix bytes round side trial
            k ω} := by
    intro k hk
    rw [quarterPrefix_next_event bytes round side trial k hk]
    apply stopped_optional_source_one_witness_pass_probability_on
      P bytes hIndependent hMeasurable hUniform
      (selectedQuarterSlotAt bytes round side trial k)
      position modulus width H M
      {ω | QuarterPassingPrefix bytes round side trial k ω}
    · intro choice
      exact (finiteHM_valid choice.val.2.2).1
    · intro choice
      have hSub : modulus choice - 3 =
          choice.val.2.2.toCallSpec.bound := by
        dsimp only [modulus]
        omega
      rw [hSub]
      exact (finiteHM_valid choice.val.2.2).2.1
    · intro choice
      exact (finiteHM_valid choice.val.2.2).2.2.1
    · intro choice
      exact (finiteHM_valid choice.val.2.2).2.2.2.1
    · intro choice
      have hSub : modulus choice - 3 =
          choice.val.2.2.toCallSpec.bound := by
        dsimp only [modulus]
        omega
      rw [hSub]
      exact Nat.le_of_lt (finiteHM_valid choice.val.2.2).2.2.2.2.2
    · intro choice
      have hPositive := (finiteHM_valid choice.val.2.2).2.2.2.2.1
      have hM := (finiteHM_valid choice.val.2.2).2.2.2.1
      have hSub : modulus choice - 3 =
          choice.val.2.2.toCallSpec.bound := by
        dsimp only [modulus]
        omega
      rw [hSub]
      exact lt_of_lt_of_le hM hPositive
    · intro choice
      have hQ := choice.property
      change 4 * (Cryptopals.Rsa39WitnessTable.passingSamples
        (choice.val.2.2.toCallSpec.bound + 3)).card ≤
          choice.val.2.2.toCallSpec.bound at hQ
      simpa only [modulus, Nat.add_sub_cancel_right]
        using hQ
    · intro choice
      have hFiber := selected_quarterPrefix_fiber_is_prefix bytes
        round side trial ⟨k, hk⟩ choice
      simpa only [selectedQuarterSlotAt, dite_eq_left hk,
        position] using hFiber
  have hTail := adaptive_prefix_tail_on P
    (fun k => {ω | QuarterPassingPrefix bytes round side trial k ω})
    80 ((1 : ℝ) / 4) (by norm_num) hStep
  have hZero : {ω : Ω |
      QuarterPassingPrefix bytes round side trial 0 ω} = Set.univ := by
    ext ω
    simp [quarterPrefix_zero]
  rw [hZero] at hTail
  have hPow : ((1 : ℝ) / 4)^80 = 1 / 2^160 := by
    norm_num [div_pow, show (4 : ℝ) = 2^2 by norm_num, ← pow_mul]
  rw [hPow] at hTail
  simpa using hTail

end Cryptopals.Rsa39QuarterPrefixLaw
