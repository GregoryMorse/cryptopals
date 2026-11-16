import Rsa39PairHistoryLaw
import Rsa39CertifiedBadPairs

/-!
The actual first-hit history has the full 256-round 2^-160 tail under IID
uniform OS bytes and the named published theta estimate. The finite bad
population is derived from the exact source filters, not a new premise.
Actual source pair-cap coverage is a separate deterministic obligation.
-/

namespace Cryptopals.Rsa39CertifiedPairTail

open Cryptopals.Rsa39PairHistoryLaw
open Cryptopals.Rsa39PairHistoryEvent
open Cryptopals.Rsa39CertifiedBadPairs
open Cryptopals.Rsa39PrimeBudget
open Cryptopals.Rsa39PrimeBands
open Cryptopals.Rsa39FreshOffset
open MeasureTheory ProbabilityTheory

theorem published_prime_population_positive (hPublished : PublishedThetaBound) : 0 < primeCores.card := by
  have hBound : 100 ≤ primeCores.card := (source_band_counts_from_published hPublished).2.1
  exact lt_of_lt_of_le (by decide : 0 < 100) hBound

theorem full_certified_bad_history_probability
    {Ω : Type*} [MeasurableSpace Ω] (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256) (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (hUniform : ∀ index, HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (hPublished : PublishedThetaBound) :
    P.real {ω | BadHitPrefix bytes certifiedBadPairs 256 ω} ≤ (1 : ℝ) / 2^160 := by
  exact full_badHitPrefix_probability P bytes hIndependent hMeasurable hUniform
    (published_prime_population_positive hPublished) certifiedBadPairs certifiedBadPairs_members
    (certifiedBadPairs_fraction hPublished)

end Cryptopals.Rsa39CertifiedPairTail
