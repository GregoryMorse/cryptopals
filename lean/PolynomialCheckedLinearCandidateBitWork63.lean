import PolynomialCheckedSourceCandidateBitWork63

set_option autoImplicit false
set_option Elab.async false

/-! Field-operation charge for the actual first-match linear EDF seed scan. -/
namespace Cryptopals.PolynomialCheckedLinearCandidateBitWork63

open GF128WordPolynomial GF128WordDivision GF128WordEDF
open GF128WordDivisionSteps63 EdfSource63 EdfLinearScan63 EdfProperGcd63
open PolynomialCheckedSourceCandidateBitWork63

abbrev Word := GF128Bit.Word

def linearTest (state : EDFBucket) (seed : List Word) : Bool :=
  decide (Proper state (traceSeed state seed))

def linearCharged (state : EDFBucket) :
    Nat × Nat × Option (List Word) :=
  chargedFirst (linearTest state)
    (fun seed => candidateBitCharge state seed 128) seeds

theorem linear_seed_length_le_three (seed : List Word)
    (member : seed ∈ seeds) : seed.length ≤ 3 := by
  rw [seeds] at member
  rcases List.mem_append.mp member with mixed | basis
  · obtain ⟨counter, _, same⟩ := List.mem_map.mp mixed
    subst seed
    unfold EdfCubicIdentity63.mixedSeed
    exact (trim_words_length_le _).trans (by simp)
  · obtain ⟨bit, _, same⟩ := List.mem_map.mp basis
    subst seed
    simp [basis_seed_exact]

theorem linear_charged_result (state : EDFBucket) :
    (linearCharged state).2.2 = firstSeed state := by
  have result := (charged_first_refines (linearTest state)
    (fun seed => candidateBitCharge state seed 128) seeds).2
  rw [EdfWork63.counted_first_refines] at result
  change (chargedFirst (linearTest state)
    (fun seed => candidateBitCharge state seed 128) seeds).2.2 =
      seeds.find? (fun seed => decide (Proper state (traceSeed state seed))) at result
  simpa only [linearCharged, linearTest, firstSeed] using result

theorem linear_charged_bit_cap (state : EDFBucket)
    (degreeBound : (denote state.value).natDegree ≤ 4) :
    (linearCharged state).2.1 ≤ 36002603612160 := by
  have canonicalLength := canonical_length_eq_degree_add_one
    state.value state.nonempty
  rw [state.canonical] at canonicalLength
  have width : state.value.length ≤ 5 := by omega
  let cost := fun seed : List Word => candidateBitCharge state seed 128
  have localBound : ∀ seed ∈ seeds,
      cost seed ≤ degreeFourCandidateCap := by
    intro seed member
    exact candidate_bit_charge_le_degree_four state seed 128
      width ((linear_seed_length_le_three seed member).trans (by omega))
      (by omega)
  have charged := charged_first_charge_le
    (linearTest state) cost seeds degreeFourCandidateCap localBound
  have count := (charged_first_refines
    (linearTest state) cost seeds).1
  rw [count] at charged
  have tests := EdfWork63.counted_first_bound (linearTest state) seeds
  rw [seeds_length] at tests
  have scaled := (Nat.mul_le_mul_right degreeFourCandidateCap tests)
  have numeric : 136 * degreeFourCandidateCap = 36002603612160 := by
    rw [degree_four_candidate_cap_value]
  dsimp only [linearCharged, cost]
  exact (charged.trans scaled).trans (by rw [numeric])

end Cryptopals.PolynomialCheckedLinearCandidateBitWork63
