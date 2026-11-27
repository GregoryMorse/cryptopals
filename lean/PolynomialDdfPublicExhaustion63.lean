import PolynomialDdfPublicPrefixBridge63

set_option autoImplicit false

namespace Cryptopals.PolynomialDdfPublicExhaustion63

open Polynomial GF128WordPolynomial GF128WordDivision GF128WordSquareFree GF128WordFrobenius
open DdfCachedState63 DdfCachedLoop63
open PolynomialDdfPublicPrefixBridge63

private theorem denote_unit_words :
    denote ([1] : List GF128WordPolynomial.Word) = 1 := by
  simp only [denote, mul_zero, add_zero]
  rw [GF128Rabin.wordToField_one, map_one]

/-- Omitting the public unit buckets preserves the polynomial product. -/
theorem public_bucket_product_eq_run (rounds : Nat) (state : DDFState) :
    DdfCachedLoop63.product (publicBuckets rounds state) =
      ddfBucketProduct (ddfRun rounds state).1 := by
  induction rounds generalizing state with
  | zero => rfl
  | succ rounds ih =>
      by_cases unit : ddfBucket state = [1]
      · simp only [publicBuckets, unit, ite_true, ddfRun,
          ddfBucketProduct, denote_unit_words, one_mul]
        exact ih (ddfStep state)
      · simp only [publicBuckets, unit, ite_false, ddfRun,
          DdfCachedLoop63.product, ddfBucketProduct]
        rw [ih (ddfStep state)]

theorem ddf_run_final_eq_iter (rounds : Nat) (state : DDFState) :
    (ddfRun rounds state).2 = ddfIter rounds state := by
  induction rounds generalizing state with
  | zero => rfl
  | succ rounds ih =>
      exact ih (ddfStep state)

/-- Any DDF budget that advances the degree counter past the initial
    polynomial degree exhausts the remaining monic factor. -/
theorem ddf_run_remainder_one_of_budget (rounds : Nat) (state : DDFState)
    (budget : (denote state.current).natDegree < state.degree + rounds) :
    denote (ddfRun rounds state).2.current = 1 := by
  let finalState := (ddfRun rounds state).2
  have finalDivides : denote finalState.current ∣ denote state.current := by
    refine ⟨ddfBucketProduct (ddfRun rounds state).1, ?_⟩
    calc
      denote state.current =
          ddfBucketProduct (ddfRun rounds state).1 *
            denote finalState.current :=
        (ddfRun_reconstruction rounds state).symm
      _ = denote finalState.current *
          ddfBucketProduct (ddfRun rounds state).1 := by ring
  have finalDegreeLe : (denote finalState.current).natDegree ≤
      (denote state.current).natDegree :=
    Polynomial.natDegree_le_of_dvd finalDivides
      (denote_nonzero_of_trim_nonempty state.current state.currentNonempty)
  have finalIndex : finalState.degree = state.degree + rounds :=
    ddfRun_degree rounds state
  by_contra notOne
  have notUnit : ¬ IsUnit (denote finalState.current) := by
    intro unit
    exact notOne (finalState.currentMonic.eq_one_of_isUnit unit)
  obtain ⟨factor, irreducible, dividesFinal⟩ :=
    WfDvdMonoid.exists_irreducible_factor notUnit
      finalState.currentMonic.ne_zero
  have factorLower := finalState.minimumDegree factor irreducible dividesFinal
  have factorUpper := Polynomial.natDegree_le_of_dvd dividesFinal
    finalState.currentMonic.ne_zero
  omega

/-- The public suffix after the cached stopping point exhausts that
    remainder within the original polynomial-degree round budget. -/
theorem cached_stop_suffix_remainder_one (state : State) :
    denote (ddfIter
      ((denote state.algebra.current).natDegree - (loop state).rounds)
      (loop state).finalState.algebra).current = 1 := by
  let D := (denote state.algebra.current).natDegree
  let tail := (loop state).finalState.algebra
  have roundsLe := PolynomialDdfPublicPrefixBridge63.loop_rounds_le_current_degree state
  have finalDivides : denote tail.current ∣ denote state.algebra.current := by
    refine ⟨DdfCachedLoop63.product (loop state).entries, ?_⟩
    calc
      denote state.algebra.current =
          DdfCachedLoop63.product (loop state).entries * denote tail.current :=
        (loop_reconstruction state).symm
      _ = denote tail.current * DdfCachedLoop63.product (loop state).entries := by ring
  have tailDegreeLe : (denote tail.current).natDegree ≤ D :=
    Polynomial.natDegree_le_of_dvd finalDivides state.algebra.currentMonic.ne_zero
  have tailIndex : tail.degree = state.algebra.degree + (loop state).rounds :=
    loop_index state
  have positive := state.algebra.degreePositive
  have roundSum : (loop state).rounds + (D - (loop state).rounds) = D :=
    Nat.add_sub_of_le roundsLe
  have budget : (denote tail.current).natDegree < tail.degree + (D - (loop state).rounds) := by
    omega
  have exhausted := ddf_run_remainder_one_of_budget (D - (loop state).rounds)
    tail budget
  rw [ddf_run_final_eq_iter] at exhausted
  exact exhausted

/-- The ordered public suffix has product equal to the cached controller's
    irreducible terminal polynomial, even though its exact list identity is
    not yet established. -/
theorem cached_stop_suffix_product (state : State) :
    DdfCachedLoop63.product
      (publicBuckets
        ((denote state.algebra.current).natDegree - (loop state).rounds)
        (loop state).finalState.algebra) =
      denote (loop state).finalState.algebra.current := by
  let rounds := (denote state.algebra.current).natDegree - (loop state).rounds
  let tail := (loop state).finalState.algebra
  have reconstruction := ddfRun_reconstruction rounds tail
  rw [ddf_run_final_eq_iter] at reconstruction
  have exhausted := cached_stop_suffix_remainder_one state
  rw [exhausted, mul_one] at reconstruction
  rw [public_bucket_product_eq_run]
  exact reconstruction

end Cryptopals.PolynomialDdfPublicExhaustion63
