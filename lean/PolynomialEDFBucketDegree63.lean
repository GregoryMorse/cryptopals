import PolynomialEDFCandidateUniformWork63

set_option autoImplicit false

namespace Cryptopals.PolynomialEDFBucketDegree63

open GF128WordEDF GF128WordPolynomial

/-- An EDF bucket's prescribed irreducible-factor degree does not exceed the
    degree of its polynomial. This discharges the local degree invariant needed
    to turn per-candidate division counts into a uniform bound. -/
theorem bucket_degree_le_natDegree (state : EDFBucket) :
    state.degree ≤ (denote state.value).natDegree := by
  obtain ⟨factor, irreducible, divides⟩ :=
    Polynomial.exists_irreducible_of_natDegree_pos state.positiveDegree
  rw [← state.irreducibleDegree factor irreducible divides]
  exact Polynomial.natDegree_le_of_dvd divides state.monic.ne_zero

/-- A candidate at a degree-`D` bucket uses at most `1 + 129 * D`
    polynomial divisions, independently of its seed coordinates. -/
theorem candidate_divisions_le_degree (state : EDFBucket)
    (power : Nat) (bit : Fin 128) :
    (PolynomialEDFCandidateWork63.candidateWithDivisionCount
      state power bit).2 ≤
      1 + 129 * (denote state.value).natDegree := by
  have localBound :=
    PolynomialEDFCandidateUniformWork63.candidate_divisions_le
      state power bit
  have degreeBound := bucket_degree_le_natDegree state
  omega

end Cryptopals.PolynomialEDFBucketDegree63
