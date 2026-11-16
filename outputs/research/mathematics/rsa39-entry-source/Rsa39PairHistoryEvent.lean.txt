import Rsa39FirstHitPairLaw

/-!
Rejected first-hit pairs and their complete round history. Conditioning is
an actual set intersection; no completed-search IID law is introduced.
-/

namespace Cryptopals.Rsa39PairHistoryEvent

open Cryptopals.Rsa39FirstHitLaw
open Cryptopals.Rsa39FirstHitPairLaw
open Cryptopals.Rsa39CoreSubsetLaw
open Cryptopals.Rsa39ScheduledTrace

set_option maxRecDepth 10000
set_option exponentiation.threshold 1000000

theorem firstHitOn_current_inter {Ω : Type*}
    (bytes : Nat → Ω → Fin 256) (round : RoundIndex) (side : SideIndex)
    (cores : Finset Core) (current : Set Ω) :
    FirstHitOn bytes round side cores current = FirstHitOn bytes round side cores Set.univ ∩ current := by
  ext ω
  simp only [FirstHitOn, FirstHitAtOn, Set.mem_iUnion, Set.mem_inter_iff,
    Set.mem_ofPred_eq, Set.mem_univ, and_true]
  constructor
  · rintro ⟨trial, choice, ⟨hSelected, hMiss, hCurrent⟩, hCore⟩
    exact ⟨⟨trial, choice, ⟨hSelected, hMiss⟩, hCore⟩, hCurrent⟩
  · rintro ⟨⟨trial, choice, ⟨hSelected, hMiss⟩, hCore⟩, hCurrent⟩
    exact ⟨trial, choice, ⟨hSelected, hMiss, hCurrent⟩, hCore⟩

theorem firstHitPairOn_current_inter {Ω : Type*}
    (bytes : Nat → Ω → Fin 256) (round : RoundIndex) (p q : Core) (current : Set Ω) :
    FirstHitPairOn bytes round p q current = FirstHitPairOn bytes round p q Set.univ ∩ current := by
  calc
    FirstHitPairOn bytes round p q current =
        FirstHitOn bytes round ⟨1, by decide⟩ {q} Set.univ ∩
          FirstHitOn bytes round ⟨0, by decide⟩ {p} current :=
      firstHitOn_current_inter bytes round ⟨1, by decide⟩ {q} _
    _ = (FirstHitOn bytes round ⟨1, by decide⟩ {q} Set.univ ∩
          FirstHitOn bytes round ⟨0, by decide⟩ {p} Set.univ) ∩ current := by
      rw [firstHitOn_current_inter bytes round ⟨0, by decide⟩ {p} current, Set.inter_assoc]
    _ = FirstHitPairOn bytes round p q Set.univ ∩ current := by
      rw [FirstHitPairOn, firstHitOn_current_inter bytes round ⟨1, by decide⟩ {q}
        (FirstHitOn bytes round ⟨0, by decide⟩ {p} Set.univ)]

def BadHitPairOn {Ω : Type*} (bytes : Nat → Ω → Fin 256)
    (round : RoundIndex) (bad : Finset (Core × Core)) (current : Set Ω) : Set Ω :=
  ⋃ pair : {pair : Core × Core // pair ∈ bad}, FirstHitPairOn bytes round pair.val.1 pair.val.2 current

theorem badHitPairOn_current_inter {Ω : Type*}
    (bytes : Nat → Ω → Fin 256) (round : RoundIndex) (bad : Finset (Core × Core)) (current : Set Ω) :
    BadHitPairOn bytes round bad current = BadHitPairOn bytes round bad Set.univ ∩ current := by
  ext ω
  constructor
  · intro hMember
    obtain ⟨pair, hPair⟩ := Set.mem_iUnion.mp hMember
    rw [firstHitPairOn_current_inter bytes round pair.val.1 pair.val.2 current] at hPair
    exact ⟨Set.mem_iUnion.mpr ⟨pair, hPair.1⟩, hPair.2⟩
  · rintro ⟨hMember, hCurrent⟩
    obtain ⟨pair, hPair⟩ := Set.mem_iUnion.mp hMember
    apply Set.mem_iUnion.mpr
    refine ⟨pair, ?_⟩
    rw [firstHitPairOn_current_inter bytes round pair.val.1 pair.val.2 current]
    exact ⟨hPair, hCurrent⟩

def BadHitPrefix {Ω : Type*} (bytes : Nat → Ω → Fin 256)
    (bad : Finset (Core × Core)) (count : Nat) (ω : Ω) : Prop :=
  ∀ round : RoundIndex, round.val < count → ω ∈ BadHitPairOn bytes round bad Set.univ

theorem badHitPrefix_zero {Ω : Type*} (bytes : Nat → Ω → Fin 256) (bad : Finset (Core × Core)) :
    {ω | BadHitPrefix bytes bad 0 ω} = Set.univ := by
  ext ω; simp [BadHitPrefix]

theorem badHitPrefix_succ {Ω : Type*} (bytes : Nat → Ω → Fin 256)
    (bad : Finset (Core × Core)) (count : Nat) (hCount : count < 256) (ω : Ω) :
    BadHitPrefix bytes bad (count + 1) ω ↔
      BadHitPrefix bytes bad count ω ∧ ω ∈ BadHitPairOn bytes ⟨count, hCount⟩ bad Set.univ := by
  constructor
  · intro hPrefix
    exact ⟨fun round hLess => hPrefix round (by omega), hPrefix ⟨count, hCount⟩ (by simp)⟩
  · rintro ⟨hPrefix, hCurrent⟩ round hLess
    by_cases hEqual : round.val = count
    · have hRound : round = ⟨count, hCount⟩ := Fin.ext hEqual
      simpa only [hRound] using hCurrent
    · exact hPrefix round (by omega)

theorem badHitPrefix_next_event {Ω : Type*} (bytes : Nat → Ω → Fin 256)
    (bad : Finset (Core × Core)) (count : Nat) (hCount : count < 256) :
    {ω | BadHitPrefix bytes bad (count + 1) ω} =
      BadHitPairOn bytes ⟨count, hCount⟩ bad {ω | BadHitPrefix bytes bad count ω} := by
  rw [badHitPairOn_current_inter]
  ext ω
  exact (badHitPrefix_succ bytes bad count hCount ω).trans and_comm

end Cryptopals.Rsa39PairHistoryEvent
