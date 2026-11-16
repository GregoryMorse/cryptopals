import Rsa39PairHistoryEvent

/-!
Complete prior rejected-pair histories are determined by bytes before the
next selected candidate call. The first search's hit can also be retained
while conditioning the second search on that entire history.
-/

namespace Cryptopals.Rsa39PairHistoryCausal

open Cryptopals.Rsa39PairHistoryEvent
open Cryptopals.Rsa39FirstHitCausal
open Cryptopals.Rsa39FirstHitLaw
open Cryptopals.Rsa39FirstHitPairLaw
open Cryptopals.Rsa39CoreSubsetLaw
open Cryptopals.Rsa39CandidatePrefixEvent
open Cryptopals.Rsa39MillerRabinSource
open Cryptopals.Rsa39SlotSelector
open Cryptopals.Rsa39ExecutionOrder
open Cryptopals.Rsa39SamplerCallSchedule
open Cryptopals.Rsa39ScheduledTrace
open MeasureTheory

theorem badHitPair_before_round_call_causal
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (first second : Ω)
    (earlier later : RoundIndex) (hRound : earlier.val < later.val)
    (side : SideIndex) (trial : CandidateIndex) (choice : SlotChoice) (bad : Finset (Core × Core))
    (hSelected : selectedDraw bytes later side trial first = some choice)
    (hBad : first ∈ BadHitPairOn bytes earlier bad Set.univ)
    (hBytes : ∀ index < choice.2.1.val, bytes index first = bytes index second) :
    second ∈ BadHitPairOn bytes earlier bad Set.univ := by
  obtain ⟨pair, hPair⟩ := Set.mem_iUnion.mp hBad
  change first ∈ FirstHitOn bytes earlier ⟨1, by decide⟩ {pair.val.2}
    (FirstHitOn bytes earlier ⟨0, by decide⟩ {pair.val.1} Set.univ) at hPair
  rw [firstHitOn_current_inter] at hPair
  have hRaw := ((selectedDraw_eq_some_iff bytes later side trial first choice).mp hSelected).1
  have hFirst := firstHit_before_call_causal bytes first second earlier ⟨0, by decide⟩ {pair.val.1}
    (.inl (later, side, trial, ⟨0, by decide⟩)) choice
    (fun _ => rank_before_next_round _ _ earlier later rfl rfl hRound) hRaw hPair.2 hBytes
  have hSecond := firstHit_before_call_causal bytes first second earlier ⟨1, by decide⟩ {pair.val.2}
    (.inl (later, side, trial, ⟨0, by decide⟩)) choice
    (fun _ => rank_before_next_round _ _ earlier later rfl rfl hRound) hRaw hPair.1 hBytes
  apply Set.mem_iUnion.mpr
  refine ⟨pair, ?_⟩
  change second ∈ FirstHitOn bytes earlier ⟨1, by decide⟩ {pair.val.2}
    (FirstHitOn bytes earlier ⟨0, by decide⟩ {pair.val.1} Set.univ)
  rw [firstHitOn_current_inter]
  exact ⟨hSecond, hFirst⟩

theorem badHitPrefix_causal
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (first second : Ω)
    (round : RoundIndex) (side : SideIndex) (trial : CandidateIndex) (choice : SlotChoice)
    (bad : Finset (Core × Core))
    (hSelected : selectedDraw bytes round side trial first = some choice)
    (hPrefix : BadHitPrefix bytes bad round.val first)
    (hBytes : ∀ index < choice.2.1.val, bytes index first = bytes index second) :
    BadHitPrefix bytes bad round.val second := by
  intro earlier hEarlier
  exact badHitPair_before_round_call_causal bytes first second earlier round hEarlier side trial choice bad
    hSelected (hPrefix earlier hEarlier) hBytes

theorem badHitPrefix_prefix_condition
    {Ω : Type*} [MeasurableSpace Ω] (bytes : Nat → Ω → Fin 256)
    (round : RoundIndex) (side : SideIndex) (bad : Finset (Core × Core)) :
    PrefixCondition bytes round side {ω | BadHitPrefix bytes bad round.val ω} := by
  apply prefixCondition_of_causal
  intro trial choice first second hSelected hPrefix hBytes
  exact badHitPrefix_causal bytes first second round side trial choice bad hSelected hPrefix hBytes

theorem second_search_badHitPrefix_firstHit_condition
    {Ω : Type*} [MeasurableSpace Ω] (bytes : Nat → Ω → Fin 256)
    (round : RoundIndex) (p : Core) (bad : Finset (Core × Core)) :
    PrefixCondition bytes round ⟨1, by decide⟩
      (FirstHitOn bytes round ⟨0, by decide⟩ {p} {ω | BadHitPrefix bytes bad round.val ω}) := by
  apply prefixCondition_of_causal
  intro trial choice first second hSelected hHit hBytes
  rw [firstHitOn_current_inter] at hHit ⊢
  have hRaw := ((selectedDraw_eq_some_iff bytes round ⟨1, by decide⟩ trial first choice).mp hSelected).1
  have hFirst := firstHit_before_call_causal bytes first second round ⟨0, by decide⟩ {p}
    (.inl (round, ⟨1, by decide⟩, trial, ⟨0, by decide⟩)) choice
    (fun earlier => first_search_before_second round earlier _ trial _) hRaw hHit.1 hBytes
  exact ⟨hFirst, badHitPrefix_causal bytes first second round ⟨1, by decide⟩ trial choice bad
    hSelected hHit.2 hBytes⟩

end Cryptopals.Rsa39PairHistoryCausal
