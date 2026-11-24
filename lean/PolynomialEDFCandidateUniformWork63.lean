import PolynomialEDFCandidateWork63
import GF128WordTraceLength63

set_option autoImplicit false

namespace Cryptopals.PolynomialEDFCandidateUniformWork63

open GF128WordEDF GF128WordPolynomial GF128WordDivision
open GF128WordTrace PolynomialEDFCandidateWork63

/-- Every tested EDF candidate performs one seed division, exactly
    `128 * state.degree` square-and-reduce divisions, and at most the input
    polynomial degree in Euclidean gcd divisions. This counts polynomial
    division calls, not coefficient operations inside each division. -/
theorem candidate_divisions_le (state : EDFBucket)
    (power : Nat) (bit : Fin 128) :
    (candidateWithDivisionCount state power bit).2 ≤
      1 + 128 * state.degree + (denote state.value).natDegree := by
  let seed := basisMonomialWords power bit
  let trace := traceModWords state.value seed state.nonempty
    (128 * state.degree)
  have lengthBound := GF128WordTraceLength63.traceModWords_length_lt
    state.value seed state.nonempty (128 * state.degree)
  have canonical := traceModWords_canonical state.value seed
    state.nonempty (128 * state.degree)
  have modulusLength : (trimWords state.value).length =
      (denote state.value).natDegree + 1 := by
    have exactLength := canonical_length_eq_degree_add_one
      state.value state.nonempty
    rw [state.canonical] at exactLength
    rw [state.canonical]
    exact exactLength
  have traceDegreeBound : (trimWords trace).length ≤
      (denote state.value).natDegree := by
    rw [canonical]
    omega
  have counted := candidateWithDivisionCount_work state power bit
  change (candidateWithDivisionCount state power bit).2 ≤
    1 + 128 * state.degree + (trimWords trace).length at counted
  change (candidateWithDivisionCount state power bit).2 ≤
    1 + 128 * state.degree + (denote state.value).natDegree
  omega

end Cryptopals.PolynomialEDFCandidateUniformWork63
