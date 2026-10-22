import Rsa39SlotSelector
import Rsa39ExecutionOrder
import Rsa39MillerRabinSource

/-!
The finite source slot number is a chronological clock for calls that were
actually selected. A lower witness ordinal of the same candidate executes
before a later selected ordinal, even with adaptive byte consumption.
-/

namespace Cryptopals.Rsa39SelectedSlotOrder

open Cryptopals.Rsa39SlotSelector
open Cryptopals.Rsa39ExecutionOrder
open Cryptopals.Rsa39ObservedAbort
open Cryptopals.Rsa39AdaptiveCursorTrace
open Cryptopals.Rsa39ScheduledTrace
open Cryptopals.Rsa39SamplerCallSchedule
open Cryptopals.Rsa39KeyController
open Cryptopals.Rsa39MillerRabinSource

theorem selected_slot_time_order
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (first second : CallSlot) (firstChoice secondChoice : SlotChoice)
    (hRank : chronologicalRank first < chronologicalRank second)
    (hFirst : selectedSlot witnessPass bytes first ω = some firstChoice)
    (hSecond : selectedSlot witnessPass bytes second ω = some secondChoice) :
    firstChoice.1.val < secondChoice.1.val := by
  have hFirstTag :=
    ((selectedSlot_eq_some_iff witnessPass bytes first ω firstChoice).mp
      hFirst).1
  have hSecondTag :=
    ((selectedSlot_eq_some_iff witnessPass bytes second ω secondChoice).mp
      hSecond).1
  by_contra hOrder
  have hReverse : secondChoice.1.val ≤ firstChoice.1.val := by omega
  rcases eq_or_lt_of_le hReverse with hSame | hEarlier
  · have hTagEq :
        some (first, firstChoice.2.2.toCallSpec) =
          some (second, secondChoice.2.2.toCallSpec) := by
      rw [hSame] at hSecondTag
      exact hFirstTag.symm.trans hSecondTag
    have hSlots := congrArg Prod.fst (Option.some.inj hTagEq)
    simp only at hSlots
    rw [hSlots] at hRank
    exact (Nat.lt_irrefl _ hRank)
  · have hShift : secondChoice.1.val +
        (firstChoice.1.val - secondChoice.1.val) =
          firstChoice.1.val := Nat.add_sub_of_le hReverse
    have hLater : tagKey witnessPass
        (stateAt (chooseKey witnessPass)
          (fun index => bytes index ω)
          (firstChoice.1.val - secondChoice.1.val)
          (runStateAt witnessPass
            (fun index => bytes index ω) secondChoice.1.val)) =
        some (first, firstChoice.2.2.toCallSpec) := by
      simp only [runStateAt, ← stateAt_add, hShift]
      exact hFirstTag
    have hReverseRank := stateAt_live_rank_strict witnessPass
      (fun index => bytes index ω)
      (runStateAt witnessPass
        (fun index => bytes index ω) secondChoice.1.val)
      (firstChoice.1.val - secondChoice.1.val)
      (by omega)
      (second, secondChoice.2.2.toCallSpec)
      (first, firstChoice.2.2.toCallSpec)
      hSecondTag hLater
    simp only at hReverseRank
    omega

theorem earlier_witness_selected_before
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (round : RoundIndex) (side : SideIndex)
    (trial : CandidateIndex) (earlier later : Fin 80)
    (hOrdinal : earlier.val < later.val)
    (earlierChoice laterChoice : SlotChoice)
    (hEarlier : selectedSlot witnessPass bytes
      (.inl (round, side, trial,
        ⟨earlier.val + 1, by omega⟩)) ω = some earlierChoice)
    (hLater : selectedSlot witnessPass bytes
      (.inl (round, side, trial,
        ⟨later.val + 1, by omega⟩)) ω = some laterChoice) :
    earlierChoice.1.val < laterChoice.1.val := by
  have hRank := candidate_call_advance round side trial
    ⟨earlier.val + 1, by omega⟩
    ⟨later.val + 1, by omega⟩ (by
      simp only
      omega)
  exact selected_slot_time_order bytes ω _ _ earlierChoice laterChoice
    hRank hEarlier hLater

end Cryptopals.Rsa39SelectedSlotOrder
