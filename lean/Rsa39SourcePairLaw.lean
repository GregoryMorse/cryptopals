import Rsa39PairPopulation
import Rsa39FirstPrimeLaw

/-! The ideal two-table probability bridge for the Challenge 39 source sets. -/

namespace Cryptopals.Rsa39SourcePairLaw

open Cryptopals.Rsa39PrimeBudget Cryptopals.Rsa39PrimeBands
open Cryptopals.Rsa39PairPopulation Cryptopals.Rsa39FirstPrimeLaw

set_option maxRecDepth 10000
set_option exponentiation.threshold 1000000

def sourceGood (core : Core) : Bool := decide (core ∈ primeCores)

theorem sourceGood_values : goodValues sourceGood = primeCores := by
  ext core
  simp [goodValues, sourceGood]

theorem sourceRectangle_subset :
    sourceRectangle ⊆ primeCores.product primeCores := by
  exact acceptedRectangle_subset_product upperQuarter upperThird primeCores
    (Finset.filter_subset _ _) (Finset.filter_subset _ _)

/-- A kernel-small composition theorem: any ideal finite candidate table
whose good and accepted-set cardinalities are the source cardinalities
inherits the source's published-paper 3/8 pair acceptance bound. -/
theorem source_cardinal_pair_law
    {Candidate : Type*} [Fintype Candidate] [DecidableEq Candidate]
    (hPublished : PublishedThetaBound)
    (good : Candidate → Bool)
    (accepted : Finset (Candidate × Candidate))
    (hAccepted : accepted ⊆ (goodValues good).product (goodValues good))
    (attempts : Nat) (anchor : Candidate)
    (hAnchor : good anchor = true)
    (n a b c : Nat)
    (hn : n = primeCores.card)
    (ha : a = upperQuarter.card)
    (hb : b = upperThird.card)
    (hc : c = sourceRectangle.card)
    (hGoodCard : (goodValues good).card = n)
    (hAcceptedCard : accepted.card = c) :
    3 * (pairSuccessEvent good attempts).card ≤
      8 * (pairAcceptedEvent good attempts accepted).card := by
  have hFraction := source_rectangle_fraction hPublished n a b c hn ha hb hc
  apply pair_acceptance_at_least_three_eighths
    good attempts accepted anchor hAnchor hAccepted
  simpa only [hGoodCard, hAcceptedCard] using hFraction

end Cryptopals.Rsa39SourcePairLaw
