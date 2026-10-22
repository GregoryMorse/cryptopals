import Rsa39PairHistoryCausal
import Rsa39AdaptiveTail

/-!
The full actual first-hit pair history has a 256-round geometric tail.
Every source-prefix conditioning premise is discharged by call-order
causality. The finite bad-pair population certificate remains explicit.
-/

namespace Cryptopals.Rsa39PairHistoryLaw

open Cryptopals.Rsa39PairHistoryEvent
open Cryptopals.Rsa39PairHistoryCausal
open Cryptopals.Rsa39FirstHitPairLaw
open Cryptopals.Rsa39CoreSubsetLaw
open Cryptopals.Rsa39PrimeBudget
open Cryptopals.Rsa39AdaptiveTail
open Cryptopals.Rsa39ScheduledTrace
open Cryptopals.Rsa39FreshOffset
open MeasureTheory ProbabilityTheory

theorem badHitPrefix_probability
    {Ω : Type*} [MeasurableSpace Ω] (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256) (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (hUniform : ∀ index, HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (hGood : 0 < primeCores.card) (bad : Finset (Core × Core))
    (hMembers : ∀ pair ∈ bad, pair.1 ∈ primeCores ∧ pair.2 ∈ primeCores)
    (hPopulation : 8 * bad.card ≤ 5 * primeCores.card^2)
    (count : Nat) (hCount : count ≤ 256) :
    P.real {ω | BadHitPrefix bytes bad count ω} ≤ ((5 : ℝ) / 8)^count := by
  classical
  apply adaptive_prefix_tail P (fun k => {ω | BadHitPrefix bytes bad k ω}) count
    ((5 : ℝ) / 8) (by norm_num) (badHitPrefix_zero bytes bad)
  intro k hk
  have hK : k < 256 := by omega
  rw [badHitPrefix_next_event bytes bad k hK]
  exact firstHitPair_bad_bound_on P bytes hIndependent hMeasurable hUniform ⟨k, hK⟩
    hGood bad hMembers hPopulation {ω | BadHitPrefix bytes bad k ω}
    (badHitPrefix_prefix_condition bytes ⟨k, hK⟩ ⟨0, by decide⟩ bad)
    (fun p _ => second_search_badHitPrefix_firstHit_condition bytes ⟨k, hK⟩ p bad)

theorem full_badHitPrefix_probability
    {Ω : Type*} [MeasurableSpace Ω] (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256) (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (hUniform : ∀ index, HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (hGood : 0 < primeCores.card) (bad : Finset (Core × Core))
    (hMembers : ∀ pair ∈ bad, pair.1 ∈ primeCores ∧ pair.2 ∈ primeCores)
    (hPopulation : 8 * bad.card ≤ 5 * primeCores.card^2) :
    P.real {ω | BadHitPrefix bytes bad 256 ω} ≤ (1 : ℝ) / 2^160 :=
  (badHitPrefix_probability P bytes hIndependent hMeasurable hUniform hGood bad hMembers hPopulation
    256 le_rfl).trans pair_ratio_tail

end Cryptopals.Rsa39PairHistoryLaw
