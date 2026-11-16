import Rsa39CandidatePrefixCausal
import Rsa39AdaptiveTail

/-!
The actual selected candidate history has a geometric missed-prime tail.
Variable witness consumption and optional calls introduce no multiplier for
possible byte cursors, candidate values or final observation times.
-/

namespace Cryptopals.Rsa39CandidatePrefixLaw

open Cryptopals.Rsa39CandidatePrefixCausal
open Cryptopals.Rsa39CandidatePrefixEvent
open Cryptopals.Rsa39CandidateOutputLaw
open Cryptopals.Rsa39AdaptiveTail
open Cryptopals.Rsa39SlotSelector
open Cryptopals.Rsa39PrimeBudget
open Cryptopals.Rsa39ScheduledTrace
open Cryptopals.Rsa39FreshOffset
open MeasureTheory ProbabilityTheory

theorem missedPrefix_probability
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256) (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (hUniform : ∀ index, HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (hPrime : PrimePopulationLowerBound)
    (round : RoundIndex) (side : SideIndex) (count : Nat) (hCount : count ≤ 2^17) :
    P.real {ω | MissedPrefix bytes round side count ω} ≤ ((799 : ℝ) / 800)^count := by
  classical
  apply adaptive_prefix_tail P (fun k => {ω | MissedPrefix bytes round side k ω})
    count ((799 : ℝ) / 800) (by norm_num) (missedPrefix_zero bytes round side)
  intro k hk
  have hK : k < 2^17 := by omega
  rw [missedPrefix_next_event bytes round side k hK]
  exact stopped_optional_candidate_miss_probability_on P bytes hIndependent
    hMeasurable hUniform hPrime (selectedDraw bytes round side ⟨k, hK⟩)
    (fun choice : SlotChoice => choice.2.1.val)
    {ω | MissedPrefix bytes round side k ω}
    (selected_missedPrefix_fiber_is_prefix bytes round side ⟨k, hK⟩)

theorem full_missedPrefix_probability
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256) (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (hUniform : ∀ index, HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (hPrime : PrimePopulationLowerBound) (round : RoundIndex) (side : SideIndex) :
    P.real {ω | MissedPrefix bytes round side (2^17) ω} ≤ (1 : ℝ) / 2^192 :=
  (missedPrefix_probability P bytes hIndependent hMeasurable hUniform
    hPrime round side (2^17) le_rfl).trans prime_ratio_tail

def AnyFullMissedSearch {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω) : Prop :=
  ∃ round : RoundIndex, ∃ side : SideIndex, MissedPrefix bytes round side (2^17) ω

theorem any_full_missed_search_probability
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256) (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (hUniform : ∀ index, HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (hPrime : PrimePopulationLowerBound) :
    P.real {ω | AnyFullMissedSearch bytes ω} ≤ (1 : ℝ) / 2^183 := by
  classical
  let event (slot : RoundIndex × SideIndex) : Set Ω :=
    {ω | MissedPrefix bytes slot.1 slot.2 (2^17) ω}
  have hCover : {ω | AnyFullMissedSearch bytes ω} = ⋃ slot, event slot := by
    ext ω
    simp only [AnyFullMissedSearch, Set.mem_iUnion, Set.mem_ofPred_eq, event, Prod.exists]
  rw [hCover]
  calc
    P.real (⋃ slot, event slot) ≤ ∑ slot, P.real (event slot) := measureReal_iUnion_fintype_le _
    _ ≤ ∑ _slot : RoundIndex × SideIndex, (1 : ℝ) / 2^192 := by
      apply Finset.sum_le_sum
      intro slot _
      exact full_missedPrefix_probability P bytes hIndependent hMeasurable hUniform hPrime slot.1 slot.2
    _ = (1 : ℝ) / 2^183 := by simp [RoundIndex, SideIndex]; norm_num

end Cryptopals.Rsa39CandidatePrefixLaw
