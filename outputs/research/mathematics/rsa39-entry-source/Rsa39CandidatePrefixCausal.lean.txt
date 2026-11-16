import Rsa39SelectedCallCausal
import Rsa39CandidatePrefixEvent

/-!
Every prior missed candidate and its exact sampler result is determined by
the bytes before the next selected candidate's cursor. This discharges the
conditioning premise of the relative candidate-output probability theorem.
-/

namespace Cryptopals.Rsa39CandidatePrefixCausal

open Cryptopals.Rsa39CandidatePrefixEvent
open Cryptopals.Rsa39CandidateOutputLaw
open Cryptopals.Rsa39SelectedCallCausal
open Cryptopals.Rsa39PassingPrefixCausal
open Cryptopals.Rsa39SlotSelector
open Cryptopals.Rsa39ExecutionOrder
open Cryptopals.Rsa39CandidateController
open Cryptopals.Rsa39MillerRabinSource
open Cryptopals.Rsa39SourceCursor
open Cryptopals.Rsa39FreshOffset
open Cryptopals.Rsa39ScheduledTrace
open MeasureTheory

theorem earlier_missedDraw_causal
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (first second : Ω)
    (round : RoundIndex) (side : SideIndex) (earlier later : CandidateIndex)
    (hOrder : earlier.val < later.val) (currentChoice : SlotChoice)
    (hCurrent : selectedDraw bytes round side later first = some currentChoice)
    (hMiss : MissedDraw bytes round side earlier first)
    (hBytes : ∀ index < currentChoice.2.1.val, bytes index first = bytes index second) :
    MissedDraw bytes round side earlier second := by
  obtain ⟨previousChoice, hPrevious, value, hSample, hNotPrime⟩ := hMiss
  have hPreviousPair := (selectedDraw_eq_some_iff bytes round side earlier first previousChoice).mp hPrevious
  have hCurrentPair := (selectedDraw_eq_some_iff bytes round side later first currentChoice).mp hCurrent
  have hReplay := ordered_selected_sampler_causal bytes first second
    (.inl (round, side, earlier, ⟨0, by decide⟩))
    (.inl (round, side, later, ⟨0, by decide⟩)) previousChoice currentChoice
    (candidate_trial_advance round side earlier later _ _ hOrder)
    hPreviousPair.1 hCurrentPair.1 hBytes
  have hSamples := hReplay.2
  rw [hPreviousPair.2] at hSamples
  change sampleLoop (2^1024) 129 (fun index => bytes index first) 256 previousChoice.2.1.val =
    sampleLoop (2^1024) 129 (fun index => bytes index second) 256 previousChoice.2.1.val at hSamples
  refine ⟨previousChoice,
    (selectedDraw_eq_some_iff bytes round side earlier second previousChoice).mpr
      ⟨hReplay.1, hPreviousPair.2⟩, value, ?_, hNotPrime⟩
  rw [← hSamples]
  exact hSample

theorem missedPrefix_causal
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (first second : Ω)
    (round : RoundIndex) (side : SideIndex) (current : CandidateIndex)
    (choice : SlotChoice)
    (hCurrent : selectedDraw bytes round side current first = some choice)
    (hPrefix : MissedPrefix bytes round side current.val first)
    (hBytes : ∀ index < choice.2.1.val, bytes index first = bytes index second) :
    MissedPrefix bytes round side current.val second := by
  intro earlier hOrder
  exact earlier_missedDraw_causal bytes first second round side earlier current hOrder
    choice hCurrent (hPrefix earlier hOrder) hBytes

theorem selected_missedPrefix_fiber_is_prefix
    {Ω : Type*} [MeasurableSpace Ω] (bytes : Nat → Ω → Fin 256)
    (round : RoundIndex) (side : SideIndex) (current : CandidateIndex) (choice : SlotChoice) :
    ∃ pastEvent : Set (Finset.range choice.2.1.val → Fin 256),
      MeasurableSet pastEvent ∧
      ({ω | selectedDraw bytes round side current ω = some choice} ∩
        {ω | MissedPrefix bytes round side current.val ω}) =
          pastBytes bytes choice.2.1.val ⁻¹' pastEvent := by
  let event : Set Ω := {ω | selectedDraw bytes round side current ω = some choice} ∩
    {ω | MissedPrefix bytes round side current.val ω}
  let pastEvent : Set (Finset.range choice.2.1.val → Fin 256) :=
    {prior | ∃ ω, pastBytes bytes choice.2.1.val ω = prior ∧ ω ∈ event}
  refine ⟨pastEvent, (Set.toFinite _).measurableSet, ?_⟩
  change event = pastBytes bytes choice.2.1.val ⁻¹' pastEvent
  ext ω
  constructor
  · intro hEvent; exact ⟨ω, rfl, hEvent⟩
  · rintro ⟨witness, hPast, hEvent⟩
    have hBytes : ∀ index < choice.2.1.val, bytes index witness = bytes index ω := by
      intro index hIndex
      have hSame := congrArg (fun prior => prior ⟨index, Finset.mem_range.mpr hIndex⟩) hPast
      simpa only [pastBytes] using hSame
    have hPair := (selectedDraw_eq_some_iff bytes round side current witness choice).mp hEvent.1
    have hRaw := selected_slot_causal bytes witness ω
      (.inl (round, side, current, ⟨0, by decide⟩)) choice hPair.1 hBytes
    exact ⟨(selectedDraw_eq_some_iff bytes round side current ω choice).mpr ⟨hRaw, hPair.2⟩,
      missedPrefix_causal bytes witness ω round side current choice hEvent.1 hEvent.2 hBytes⟩

end Cryptopals.Rsa39CandidatePrefixCausal
