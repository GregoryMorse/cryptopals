import PaddingMilestoneSeekBudget47

set_option autoImplicit false

namespace Cryptopals.PaddingSingleExactBudget47

open PaddingIntervals

/-- On the valid interval domain, an unsuccessful finite single-interval
    search spends its entire query budget. Its total visited quotient windows
    are bounded by `3b` times that budget. This is an exact finite-work claim,
    independent of any oracle response distribution. -/
theorem absent_spends_budget (oracle : Int → Bool) (interval : Interval)
    (modulus b first : Int) (fuel : Nat)
    (positiveB : 0 < b) (positiveModulus : 0 < modulus)
    (firstNonnegative : 0 ≤ first)
    (domain : 2 * b ≤ interval.1 ∧ interval.1 ≤ interval.2 ∧
      interval.2 < 3 * b)
    (absent : (PaddingSourceSingle.search oracle interval modulus b first fuel).answer = none) :
    (PaddingSourceSingle.search oracle interval modulus b first fuel).calls = fuel ∧
      (PaddingSourceSingle.search oracle interval modulus b first fuel).windows ≤
        (3 * b).toNat * fuel := by
  have geometry := PaddingSourceSingle.geometry_complete
    oracle interval modulus b first fuel positiveB positiveModulus
    firstNonnegative domain
  have alternative := PaddingSourceSingle.absent_or_geometry
    oracle interval modulus b first fuel absent
  rcases alternative with spent | exhausted
  · exact ⟨spent, by simpa only [spent] using geometry.2⟩
  · have impossible : False := by
      rw [geometry.1] at exhausted
      cases exhausted
    exact False.elim impossible

end Cryptopals.PaddingSingleExactBudget47
