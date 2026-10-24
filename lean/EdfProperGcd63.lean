import GF128WordEDF
import PolynomialWordCanonical

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Every computed proper gcd gives the two actual EDF child buckets.
The quotient is manual long division; the proof derives exactness, monicity,
square-freeness, equal-factor degrees, coprimality and strict descent. -/
namespace Cryptopals.EdfProperGcd63

open Polynomial GF128WordPolynomial GF128WordDivision GF128WordGCD GF128WordEDF

abbrev Word := GF128Bit.Word

def candidate (state : EDFBucket) (seed : List Word) : List Word := monicGcdWords state.value seed

theorem candidate_nonempty (state : EDFBucket) (seed : List Word) : trimWords (candidate state seed) ≠ [] :=
  monicGcdWords_trim_nonempty_of_left state.value seed state.nonempty

theorem candidate_divides (state : EDFBucket) (seed : List Word) : denote (candidate state seed) ∣ denote state.value :=
  (monicGcdWords_universal state.value seed).1

theorem candidate_seed_first (state : EDFBucket) (seed : List Word) :
    candidate state seed = monicGcdWords seed state.value := by
  have first := monicGcdWords_universal state.value seed
  have second := monicGcdWords_universal seed state.value
  have secondNonempty : monicGcdWords seed state.value ≠ [] := by
    intro empty
    have divides := second.2.1
    rw [empty] at divides
    exact state.monic.ne_zero (zero_dvd_iff.mp divides)
  have firstMonic := monicGcdWords_is_monic state.value seed
    (monicGcdWords_nonempty_of_left state.value seed state.nonempty)
  have secondMonic := monicGcdWords_is_monic seed state.value secondNonempty
  apply PolynomialWordCanonical.canonical_injective _ _ (monicGcdWords_canonical _ _) (monicGcdWords_canonical _ _)
  exact Polynomial.eq_of_dvd_of_natDegree_le_of_leadingCoeff
    (second.2.2 _ first.2.1 first.1)
    (Polynomial.natDegree_le_of_dvd (first.2.2 _ second.2.1 second.1) firstMonic.ne_zero)
    (firstMonic.trans secondMonic.symm)

def Proper (state : EDFBucket) (seed : List Word) : Prop :=
  1 < (candidate state seed).length ∧ (candidate state seed).length < state.value.length

instance (state : EDFBucket) (seed : List Word) : Decidable (Proper state seed) :=
  inferInstanceAs (Decidable (_ ∧ _))

theorem proper_iff_degree (state : EDFBucket) (seed : List Word) : Proper state seed ↔
    0 < (denote (candidate state seed)).natDegree ∧
      (denote (candidate state seed)).natDegree < (denote state.value).natDegree := by
  have divisorLength := canonical_length_eq_degree_add_one (candidate state seed) (candidate_nonempty state seed)
  have stateLength := canonical_length_eq_degree_add_one state.value state.nonempty
  have canonical : trimWords (candidate state seed) = candidate state seed := monicGcdWords_canonical _ _
  simp only [canonical, state.canonical] at divisorLength stateLength
  unfold Proper
  omega

def quotient (state : EDFBucket) (seed : List Word) : List Word :=
  (divideWords state.value (candidate state seed) (candidate_nonempty state seed)).1

theorem quotient_exact (state : EDFBucket) (seed : List Word) :
    (divideWords state.value (candidate state seed) (candidate_nonempty state seed)).2 = [] ∧
      denote (candidate state seed) * denote (quotient state seed) = denote state.value :=
  divideWords_exact_of_dvd state.value (candidate state seed) (candidate_nonempty state seed) (candidate_divides state seed)

structure Children (state : EDFBucket) (seed : List Word) where
  left : EDFBucket
  right : EDFBucket
  left_value : left.value = candidate state seed
  right_value : right.value = quotient state seed
  product : denote left.value * denote right.value = denote state.value
  degree_sum : (denote left.value).natDegree + (denote right.value).natDegree = (denote state.value).natDegree
  left_strict : (denote left.value).natDegree < (denote state.value).natDegree
  right_strict : (denote right.value).natDegree < (denote state.value).natDegree

def construct (state : EDFBucket) (seed : List Word) (proper : Proper state seed) : Children state seed := by
  have bounds := (proper_iff_degree state seed).mp proper
  have exactDivision := quotient_exact state seed
  have divisorNonzero := denote_nonzero_of_trim_nonempty _ (candidate_nonempty state seed)
  have quotientNonzero : denote (quotient state seed) ≠ 0 := by
    intro zero
    exact state.monic.ne_zero (by rw [← exactDivision.2, zero, mul_zero])
  have divisorMonic : (denote (candidate state seed)).Monic :=
    monicGcdWords_is_monic state.value seed
      (monicGcdWords_nonempty_of_left state.value seed state.nonempty)
  have quotientMonic : (denote (quotient state seed)).Monic :=
    divideWords_monic_of_dvd state.value (candidate state seed) (candidate_nonempty state seed)
      (candidate_divides state seed) divisorMonic state.monic
  have quotientDivides : denote (quotient state seed) ∣ denote state.value :=
    ⟨denote (candidate state seed), by rw [← exactDivision.2]; ring⟩
  have degreeSum : (denote (candidate state seed)).natDegree + (denote (quotient state seed)).natDegree =
      (denote state.value).natDegree := by
    rw [← exactDivision.2, Polynomial.natDegree_mul divisorNonzero quotientNonzero]
  let left : EDFBucket := {
    value := candidate state seed
    degree := state.degree
    nonempty := candidate_nonempty state seed
    canonical := monicGcdWords_canonical state.value seed
    monic := divisorMonic
    squarefree := state.squarefree.squarefree_of_dvd (candidate_divides state seed)
    degreePositive := state.degreePositive
    positiveDegree := bounds.1
    irreducibleDegree := by
      intro factor irreducible divides
      exact state.irreducibleDegree factor irreducible (divides.trans (candidate_divides state seed)) }
  let right : EDFBucket := {
    value := quotient state seed
    degree := state.degree
    nonempty := trimWords_nonempty_of_denote_nonzero _ quotientNonzero
    canonical := (divideWords_canonical state.value (candidate state seed) (candidate_nonempty state seed)).1
    monic := quotientMonic
    squarefree := state.squarefree.squarefree_of_dvd quotientDivides
    degreePositive := state.degreePositive
    positiveDegree := by omega
    irreducibleDegree := by
      intro factor irreducible divides
      exact state.irreducibleDegree factor irreducible (divides.trans quotientDivides) }
  exact ⟨left, right, rfl, rfl, exactDivision.2, degreeSum, bounds.2, by dsimp [right]; omega⟩

theorem constructed_coprime (state : EDFBucket) (seed : List Word) (proper : Proper state seed) :
    IsRelPrime (denote (construct state seed proper).left.value) (denote (construct state seed proper).right.value) := by
  apply IsRelPrime.of_squarefree_mul
  rw [(construct state seed proper).product]
  exact state.squarefree

def trySplit (state : EDFBucket) (seed : List Word) : Option (EDFBucket × EDFBucket) :=
  if proper : Proper state seed then
    let children := construct state seed proper
    some (children.left, children.right)
  else none

theorem trySplit_none_iff (state : EDFBucket) (seed : List Word) :
    trySplit state seed = none ↔ ¬Proper state seed := by
  unfold trySplit
  split <;> simp_all

theorem trySplit_complete (state : EDFBucket) (seed : List Word) (proper : Proper state seed) :
    (trySplit state seed).isSome = true := by
  simp only [trySplit, proper, dite_true, Option.isSome_some]

theorem trySplit_sound (state : EDFBucket) (seed : List Word) (children : EDFBucket × EDFBucket)
    (accepted : trySplit state seed = some children) :
    Proper state seed ∧ children.1.value = candidate state seed ∧ children.2.value = quotient state seed ∧
      denote children.1.value * denote children.2.value = denote state.value ∧
      (denote children.1.value).natDegree + (denote children.2.value).natDegree = (denote state.value).natDegree ∧
      (denote children.1.value).natDegree < (denote state.value).natDegree ∧
      (denote children.2.value).natDegree < (denote state.value).natDegree := by
  unfold trySplit at accepted
  split at accepted
  · rename_i proper
    have same := Option.some.inj accepted
    subst children
    let result := construct state seed proper
    exact ⟨proper, result.left_value, result.right_value, result.product,
      result.degree_sum, result.left_strict, result.right_strict⟩
  · contradiction

end Cryptopals.EdfProperGcd63
