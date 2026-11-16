import Rsa39PassingPrefixCausal

/-!
Replay of any earlier selected source sampler from the bytes before a later
selected call. The complete sampler result and consumed cursor are retained;
the proof applies to candidate draws, witnesses and rechecks alike.
-/

namespace Cryptopals.Rsa39SelectedCallCausal

open Cryptopals.Rsa39PassingPrefixCausal
open Cryptopals.Rsa39SelectedSlotOrder
open Cryptopals.Rsa39SlotSelector
open Cryptopals.Rsa39ExecutionOrder
open Cryptopals.Rsa39ObservedAbort
open Cryptopals.Rsa39AdaptiveCursorTrace
open Cryptopals.Rsa39SourceCursor
open Cryptopals.Rsa39KeyController
open Cryptopals.Rsa39MillerRabinSource
open Cryptopals.Rsa39SamplerCallSchedule

theorem ordered_selected_sampler_causal
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (first second : Ω)
    (earlier later : CallSlot) (previousChoice currentChoice : SlotChoice)
    (hRank : chronologicalRank earlier < chronologicalRank later)
    (hPrevious : selectedSlot witnessPass bytes earlier first = some previousChoice)
    (hCurrent : selectedSlot witnessPass bytes later first = some currentChoice)
    (hBytes : ∀ index < currentChoice.2.1.val, bytes index first = bytes index second) :
    selectedSlot witnessPass bytes earlier second = some previousChoice ∧
      sampleLoop previousChoice.2.2.toCallSpec.bound previousChoice.2.2.toCallSpec.width
        (fun index => bytes index first) 256 previousChoice.2.1.val =
      sampleLoop previousChoice.2.2.toCallSpec.bound previousChoice.2.2.toCallSpec.width
        (fun index => bytes index second) 256 previousChoice.2.1.val := by
  have hTime := selected_slot_time_order bytes first earlier later
    previousChoice currentChoice hRank hPrevious hCurrent
  have hPreviousVisit := (selectedSlot_eq_some_iff witnessPass bytes
    earlier first previousChoice).mp hPrevious
  have hCurrentVisit := (selectedSlot_eq_some_iff witnessPass bytes
    later first currentChoice).mp hCurrent
  let previousState := runStateAt witnessPass (fun index => bytes index first) previousChoice.1.val
  have hChoose : chooseKey witnessPass previousState = some previousChoice.2.2.toCallSpec := by
    have hTag : tagKey witnessPass previousState =
        some (earlier, previousChoice.2.2.toCallSpec) := hPreviousVisit.1
    rw [chooseKey, hTag]; rfl
  have hNextCursor :
      (runStateAt witnessPass (fun index => bytes index first) (previousChoice.1.val + 1)).cursor =
        (sampleLoop previousChoice.2.2.toCallSpec.bound previousChoice.2.2.toCallSpec.width
          (fun index => bytes index first) 256 previousChoice.2.1.val).2 := by
    change (advance (chooseKey witnessPass) (fun index => bytes index first) previousState).cursor = _
    simp only [advance, hChoose]
    rw [← hPreviousVisit.2]
  have hEndBound :
      (sampleLoop previousChoice.2.2.toCallSpec.bound previousChoice.2.2.toCallSpec.width
        (fun index => bytes index first) 256 previousChoice.2.1.val).2 ≤ currentChoice.2.1.val := by
    have hMono := runStateAt_cursor_mono bytes first (previousChoice.1.val + 1)
      currentChoice.1.val (by omega)
    rw [hNextCursor, hCurrentVisit.2] at hMono
    exact hMono
  have hStartBound : previousChoice.2.1.val ≤ currentChoice.2.1.val := by
    have hMono := runStateAt_cursor_mono bytes first previousChoice.1.val currentChoice.1.val (by omega)
    rw [hPreviousVisit.2, hCurrentVisit.2] at hMono
    exact hMono
  exact ⟨selected_slot_causal bytes first second earlier previousChoice hPrevious
    (fun index hIndex => hBytes index (lt_of_lt_of_le hIndex hStartBound)),
    sampleLoop_congr_consumed _ _ 256 previousChoice.2.1.val
      (fun index => bytes index first) (fun index => bytes index second)
      (fun index hIndex => hBytes index (lt_of_lt_of_le hIndex hEndBound))⟩

end Cryptopals.Rsa39SelectedCallCausal
