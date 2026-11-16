import Rsa39CandidateOutputLaw
import Rsa39PassingPrefixEvent

/-!
The missed-prime prefix contains only actual selected candidate calls with
the source's exact sampler specification. Missing calls, sampler aborts and
eligible prime hits cannot count as clean misses.
-/

namespace Cryptopals.Rsa39CandidatePrefixEvent

open Cryptopals.Rsa39CandidateOutputLaw
open Cryptopals.Rsa39PassingPrefixEvent
open Cryptopals.Rsa39SlotSelector
open Cryptopals.Rsa39CandidateController
open Cryptopals.Rsa39MillerRabinSource
open Cryptopals.Rsa39ScheduledTrace

noncomputable def selectedDraw {Ω : Type*}
    (bytes : Nat → Ω → Fin 256) (round : RoundIndex) (side : SideIndex)
    (trial : CandidateIndex) (ω : Ω) : Option SlotChoice :=
  filterSlotSpec candidateSpec
    (selectedSlot witnessPass bytes (.inl (round, side, trial, ⟨0, by decide⟩)) ω)

theorem selectedDraw_eq_some_iff {Ω : Type*}
    (bytes : Nat → Ω → Fin 256) (round : RoundIndex) (side : SideIndex)
    (trial : CandidateIndex) (ω : Ω) (choice : SlotChoice) :
    selectedDraw bytes round side trial ω = some choice ↔
      selectedSlot witnessPass bytes (.inl (round, side, trial, ⟨0, by decide⟩)) ω = some choice ∧
        choice.2.2.toCallSpec = candidateSpec :=
  filterSlotSpec_eq_some_iff candidateSpec _ choice

def MissedDraw {Ω : Type*}
    (bytes : Nat → Ω → Fin 256) (round : RoundIndex) (side : SideIndex)
    (trial : CandidateIndex) (ω : Ω) : Prop :=
  ∃ choice : SlotChoice, selectedDraw bytes round side trial ω = some choice ∧
    CandidateMiss (fun index => bytes index ω) choice.2.1.val

def MissedPrefix {Ω : Type*}
    (bytes : Nat → Ω → Fin 256) (round : RoundIndex) (side : SideIndex)
    (count : Nat) (ω : Ω) : Prop :=
  ∀ trial : CandidateIndex, trial.val < count → MissedDraw bytes round side trial ω

theorem missedPrefix_zero {Ω : Type*}
    (bytes : Nat → Ω → Fin 256) (round : RoundIndex) (side : SideIndex) :
    {ω | MissedPrefix bytes round side 0 ω} = Set.univ := by
  ext ω; simp [MissedPrefix]

theorem missedPrefix_succ {Ω : Type*}
    (bytes : Nat → Ω → Fin 256) (round : RoundIndex) (side : SideIndex)
    (count : Nat) (hCount : count < 2^17) (ω : Ω) :
    MissedPrefix bytes round side (count + 1) ω ↔
      MissedPrefix bytes round side count ω ∧ MissedDraw bytes round side ⟨count, hCount⟩ ω := by
  constructor
  · intro hPrefix
    exact ⟨fun trial hLess => hPrefix trial (by omega), hPrefix ⟨count, hCount⟩ (by simp)⟩
  · rintro ⟨hPrefix, hCurrent⟩ trial hLess
    by_cases hEqual : trial.val = count
    · have hTrial : trial = ⟨count, hCount⟩ := Fin.ext hEqual
      simpa only [hTrial] using hCurrent
    · exact hPrefix trial (by omega)

theorem missedPrefix_next_event {Ω : Type*}
    (bytes : Nat → Ω → Fin 256) (round : RoundIndex) (side : SideIndex)
    (count : Nat) (hCount : count < 2^17) :
    {ω | MissedPrefix bytes round side (count + 1) ω} =
      ⋃ choice : SlotChoice,
        ({ω | selectedDraw bytes round side ⟨count, hCount⟩ ω = some choice} ∩
          {ω | MissedPrefix bytes round side count ω}) ∩
          {ω | CandidateMiss (fun index => bytes index ω) choice.2.1.val} := by
  ext ω
  rw [Set.mem_ofPred_eq, missedPrefix_succ bytes round side count hCount ω]
  simp only [MissedDraw, Set.mem_iUnion, Set.mem_inter_iff, Set.mem_ofPred_eq]
  constructor
  · rintro ⟨hPrefix, choice, hSelected, hMiss⟩
    exact ⟨choice, ⟨hSelected, hPrefix⟩, hMiss⟩
  · rintro ⟨choice, ⟨hSelected, hPrefix⟩, hMiss⟩
    exact ⟨hPrefix, choice, hSelected, hMiss⟩

end Cryptopals.Rsa39CandidatePrefixEvent
