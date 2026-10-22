import Rsa39KeyController
import Rsa39MillerRabinHost
import Rsa39SlotSelector

/-!
The next-call tag and any predicate of the source controller state are fixed
by bytes strictly before that call's starting cursor. This supplies the
measurable-prefix half of the adaptive witness-step bound for an actual key
controller phase, including its trial number and previously passed witnesses.
-/

namespace Cryptopals.Rsa39KeyPhasePrefix

open Cryptopals.Rsa39AdaptiveCursorTrace
open Cryptopals.Rsa39FreshOffset
open Cryptopals.Rsa39KeyController
open Cryptopals.Rsa39MillerRabinSource
open Cryptopals.Rsa39SamplerCallSchedule
open Cryptopals.Rsa39ScheduledTrace
open Cryptopals.Rsa39SlotSelector
open MeasureTheory

/-- A tagged next call and any deterministic property of the current state
form a cylinder event over its past-byte prefix. -/
theorem tagged_state_fiber_is_prefix
    {Ω Label : Type*} [MeasurableSpace Ω]
    (choose : RunState → Option CallSpec)
    (tag : RunState → Option Label)
    (bytes : Nat → Ω → Fin 256)
    (steps : Nat) (start : RunState)
    (offset : Nat) (label : Label)
    (ready : RunState → Prop) :
    ∃ pastEvent : Set (Finset.range offset → Fin 256),
      MeasurableSet pastEvent ∧
      {ω | taggedNextCall choose tag (fun index => bytes index ω)
        steps start = some (offset, label) ∧
        ready (stateAt choose (fun index => bytes index ω) steps start)} =
          pastBytes bytes offset ⁻¹' pastEvent := by
  let pastEvent : Set (Finset.range offset → Fin 256) :=
    {prior | ∃ ω,
      pastBytes bytes offset ω = prior ∧
      taggedNextCall choose tag (fun index => bytes index ω)
        steps start = some (offset, label) ∧
      ready (stateAt choose (fun index => bytes index ω) steps start)}
  refine ⟨pastEvent, (Set.toFinite _).measurableSet, ?_⟩
  ext ω
  constructor
  · intro ⟨hCall, hReady⟩
    exact ⟨ω, rfl, hCall, hReady⟩
  · rintro ⟨witness, hPrefix, hCall, hReady⟩
    have hBytes : ∀ index < offset,
        bytes index witness = bytes index ω := by
      intro index hIndex
      have hMember : index ∈ Finset.range offset :=
        Finset.mem_range.mpr hIndex
      have hSame := congrArg
        (fun prior => prior ⟨index, hMember⟩) hPrefix
      simpa only [pastBytes] using hSame
    have hCallNext := taggedNextCall_causal choose tag
      (fun index => bytes index witness)
      (fun index => bytes index ω) steps start
      offset label hCall hBytes
    have hOffset :
        (stateAt choose (fun index => bytes index witness)
          steps start).cursor = offset := by
      unfold taggedNextCall at hCall
      cases hTag : tag (stateAt choose
          (fun index => bytes index witness) steps start) with
      | none => simp [hTag] at hCall
      | some selected =>
          simp only [hTag, Option.map_some, Option.some.injEq,
            Prod.mk.injEq] at hCall
          exact hCall.1
    have hState := stateAt_causal choose
      (fun index => bytes index witness)
      (fun index => bytes index ω) steps start (by
        intro index hIndex
        apply hBytes index
        rw [← hOffset]
        exact hIndex)
    exact ⟨hCallNext, hState ▸ hReady⟩

/-- Source specialization: the `witnessPass` key phase, including whether
this is a candidate witness or a `FromPrimes` recheck, is a past-byte event. -/
theorem key_phase_slot_fiber_is_prefix
    {Ω : Type*} [MeasurableSpace Ω]
    (bytes : Nat → Ω → Fin 256)
    (steps : Nat) (start : RunState)
    (offset : Nat) (slot : CallSlot) (spec : CallSpec)
    (ready : KeyPhase → Prop) :
    ∃ pastEvent : Set (Finset.range offset → Fin 256),
      MeasurableSet pastEvent ∧
      {ω | taggedNextCall (chooseKey witnessPass)
          (tagKey witnessPass) (fun index => bytes index ω)
          steps start = some (offset, (slot, spec)) ∧
        ready (keyPhaseAt witnessPass
          (stateAt (chooseKey witnessPass)
            (fun index => bytes index ω) steps start).answers)} =
          pastBytes bytes offset ⁻¹' pastEvent := by
  exact tagged_state_fiber_is_prefix
    (chooseKey witnessPass) (tagKey witnessPass)
    bytes steps start offset (slot, spec)
    (fun state => ready (keyPhaseAt witnessPass state.answers))

/-- The finite source slot selector used by the abort proof also retains any
predicate of the actual key phase at that call. In particular, a specific
candidate word and its count of already passed witnesses are known before
the next witness bytes are read. -/
theorem selected_slot_phase_fiber_is_prefix
    {Ω : Type*} [MeasurableSpace Ω]
    (bytes : Nat → Ω → Fin 256)
    (slot : CallSlot) (choice : SlotChoice)
    (ready : KeyPhase → Prop) :
    ∃ pastEvent : Set (Finset.range choice.2.1.val → Fin 256),
      MeasurableSet pastEvent ∧
      {ω | selectedSlot witnessPass bytes slot ω = some choice ∧
        ready (keyPhaseAt witnessPass
          (stateAt (chooseKey witnessPass)
            (fun index => bytes index ω) choice.1.val
            Cryptopals.Rsa39ObservedAbort.sourceStart).answers)} =
          pastBytes bytes choice.2.1.val ⁻¹' pastEvent := by
  obtain ⟨pastEvent, hMeasurable, hFiber⟩ :=
    key_phase_slot_fiber_is_prefix bytes choice.1.val
      Cryptopals.Rsa39ObservedAbort.sourceStart
      choice.2.1.val slot choice.2.2.toCallSpec ready
  refine ⟨pastEvent, hMeasurable, ?_⟩
  rw [← hFiber]
  ext ω
  change (selectedSlot witnessPass bytes slot ω = some choice ∧
    ready (keyPhaseAt witnessPass
      (stateAt (chooseKey witnessPass)
        (fun index => bytes index ω) choice.1.val
          Cryptopals.Rsa39ObservedAbort.sourceStart).answers)) ↔
    (taggedNextCall (chooseKey witnessPass) (tagKey witnessPass)
      (fun index => bytes index ω) choice.1.val
        Cryptopals.Rsa39ObservedAbort.sourceStart =
        some (choice.2.1.val, (slot, choice.2.2.toCallSpec)) ∧
      ready (keyPhaseAt witnessPass
        (stateAt (chooseKey witnessPass)
          (fun index => bytes index ω) choice.1.val
            Cryptopals.Rsa39ObservedAbort.sourceStart).answers))
  rw [selectedSlot_eq_some_iff, visitChoice_eq_taggedNextCall]

end Cryptopals.Rsa39KeyPhasePrefix
