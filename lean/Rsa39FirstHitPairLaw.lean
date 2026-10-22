import Rsa39FirstHitCausal
import Rsa39PairDomination

/-!
The two actual first-eligible-prime hits are subuniform jointly, including
early source stops. Conditional first-hit domination replaces an unjustified
IID assertion about completed prime searches.
-/

namespace Cryptopals.Rsa39FirstHitPairLaw

open Cryptopals.Rsa39FirstHitCausal
open Cryptopals.Rsa39FirstHitLaw
open Cryptopals.Rsa39CoreSubsetLaw
open Cryptopals.Rsa39PairDomination
open Cryptopals.Rsa39PrimeBudget
open Cryptopals.Rsa39ScheduledTrace
open Cryptopals.Rsa39FreshOffset
open MeasureTheory ProbabilityTheory

set_option maxRecDepth 10000
set_option exponentiation.threshold 1000000

def FirstHitPairOn {Ω : Type*} (bytes : Nat → Ω → Fin 256)
    (round : RoundIndex) (p q : Core) (current : Set Ω) : Set Ω :=
  FirstHitOn bytes round ⟨1, by decide⟩ {q}
    (FirstHitOn bytes round ⟨0, by decide⟩ {p} current)

theorem singleton_subset_primes (p : Core) (hPrime : p ∈ primeCores) :
    ({p} : Finset Core) ⊆ primeCores := by
  intro q hQ
  have hEq : q = p := Finset.mem_singleton.mp hQ
  simpa only [hEq] using hPrime

theorem firstHitPair_second_domination
    {Ω : Type*} [MeasurableSpace Ω] (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256) (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (hUniform : ∀ index, HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (round : RoundIndex) (p q : Core) (hQ : q ∈ primeCores) (current : Set Ω)
    (hPrefix : PrefixCondition bytes round ⟨1, by decide⟩
      (FirstHitOn bytes round ⟨0, by decide⟩ {p} current)) :
    (primeCores.card : ℝ) * P.real (FirstHitPairOn bytes round p q current) ≤
      P.real (FirstHitOn bytes round ⟨0, by decide⟩ {p} current) := by
  have hBound := firstHitOn_subset_domination P bytes hIndependent hMeasurable hUniform
    round ⟨1, by decide⟩ {q} (singleton_subset_primes q hQ)
    (FirstHitOn bytes round ⟨0, by decide⟩ {p} current) hPrefix
  simpa only [FirstHitPairOn, Finset.card_singleton, Nat.cast_one, one_mul] using hBound

theorem firstHitPair_bad_bound_on
    {Ω : Type*} [MeasurableSpace Ω] (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256) (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (hUniform : ∀ index, HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (round : RoundIndex) (hGood : 0 < primeCores.card) (bad : Finset (Core × Core))
    (hMembers : ∀ pair ∈ bad, pair.1 ∈ primeCores ∧ pair.2 ∈ primeCores)
    (hPopulation : 8 * bad.card ≤ 5 * primeCores.card^2)
    (current : Set Ω) (hFirst : PrefixCondition bytes round ⟨0, by decide⟩ current)
    (hSecond : ∀ p ∈ primeCores, PrefixCondition bytes round ⟨1, by decide⟩
      (FirstHitOn bytes round ⟨0, by decide⟩ {p} current)) :
    P.real (⋃ pair : {pair : Core × Core // pair ∈ bad},
      FirstHitPairOn bytes round pair.val.1 pair.val.2 current) ≤ (5 : ℝ) / 8 * P.real current := by
  apply weighted_pair_rejection_bound P primeCores hGood bad hMembers hPopulation current
    (fun p => FirstHitOn bytes round ⟨0, by decide⟩ {p} current)
    (fun p q => FirstHitPairOn bytes round p q current) _
  · intro p hP
    have hBound := firstHitOn_subset_domination P bytes hIndependent hMeasurable hUniform
      round ⟨0, by decide⟩ {p} (singleton_subset_primes p hP) current hFirst
    simpa only [Finset.card_singleton, Nat.cast_one, one_mul] using hBound
  · intro pair hPair
    have hPairMembers := hMembers pair hPair
    exact firstHitPair_second_domination P bytes hIndependent hMeasurable hUniform
      round pair.1 pair.2 hPairMembers.2 current (hSecond pair.1 hPairMembers.1)
  · exact Set.Subset.refl _

theorem source_firstHitPair_bad_bound
    {Ω : Type*} [MeasurableSpace Ω] (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256) (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (hUniform : ∀ index, HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (round : RoundIndex) (hGood : 0 < primeCores.card) (bad : Finset (Core × Core))
    (hMembers : ∀ pair ∈ bad, pair.1 ∈ primeCores ∧ pair.2 ∈ primeCores)
    (hPopulation : 8 * bad.card ≤ 5 * primeCores.card^2) :
    P.real (⋃ pair : {pair : Core × Core // pair ∈ bad},
      FirstHitPairOn bytes round pair.val.1 pair.val.2 Set.univ) ≤ (5 : ℝ) / 8 := by
  have hBound := firstHitPair_bad_bound_on P bytes hIndependent hMeasurable hUniform
    round hGood bad hMembers hPopulation Set.univ (unconditional_prefix_condition bytes round ⟨0, by decide⟩)
    (fun p _ => second_search_firstHit_prefix_condition bytes round {p})
  have hUnit : P.real Set.univ = 1 := by simp [measureReal_def]
  rw [hUnit, mul_one] at hBound
  exact hBound

end Cryptopals.Rsa39FirstHitPairLaw
