import GF128WordDivisionBitWork63
import PolynomialCheckedSourceEdfAppendWork63

set_option autoImplicit false
set_option Elab.async false

/-! Charge the quotient division made by the actual checked EDF source tree. -/
namespace Cryptopals.PolynomialCheckedSourceEdfQuotientBitWork63

open GF128WordPolynomial GF128WordDivision GF128WordEDF
open EdfProperGcd63 EdfSource63 EdfWork63 GF128WordDivisionBitWork63

def sourceQuotientBitCharge (state : EDFBucket) (seed : List GF128Bit.Word) : Nat :=
  (divideWordsWithBitWork state.value (candidate state seed)
    (candidate_nonempty state seed)).bitCharge

theorem source_quotient_result (state : EDFBucket) (seed : List GF128Bit.Word) :
    (divideWordsWithBitWork state.value (candidate state seed)
      (candidate_nonempty state seed)).quotient = quotient state seed := by
  exact congrArg Prod.fst (divide_words_bit_result state.value
    (candidate state seed) (candidate_nonempty state seed))

def nodeCap (degree : Nat) : Nat :=
  (degree + 1) * ((degree + 1 + 514) * BitCap)

theorem node_cap_mono (left right : Nat) (bound : left ≤ right) :
    nodeCap left ≤ nodeCap right := by
  unfold nodeCap
  gcongr

theorem source_quotient_bit_charge_le (state : EDFBucket) (seed : List GF128Bit.Word)
    (proper : Proper state seed) :
    sourceQuotientBitCharge state seed ≤ nodeCap (denote state.value).natDegree := by
  have bound := divide_words_bit_charge_le state.value
    (candidate state seed) (candidate_nonempty state seed)
  have scaled := Nat.mul_le_mul_left state.value.length
    (Nat.mul_le_mul_right BitCap (Nat.add_le_add_right (Nat.le_of_lt proper.2) 514))
  unfold sourceQuotientBitCharge
  have charged := bound.trans scaled
  have parentLength := canonical_length_eq_degree_add_one state.value state.nonempty
  rw [state.canonical] at parentLength
  simpa only [nodeCap, parentLength] using charged

def quotientTreeWork (state : EDFBucket) : Nat :=
  match found : selectSeed state with
  | none => 0
  | some seed =>
      let children := construct state seed (select_sound state seed found)
      sourceQuotientBitCharge state seed +
        quotientTreeWork children.left + quotientTreeWork children.right
  termination_by (denote state.value).natDegree
  decreasing_by
    · exact (construct state seed (select_sound state seed found)).left_strict
    · exact (construct state seed (select_sound state seed found)).right_strict

theorem quotient_tree_at_none (state : EDFBucket)
    (exhausted : selectSeed state = none) : quotientTreeWork state = 0 := by
  rw [quotientTreeWork]
  split
  · rfl
  · rename_i seed found
    rw [exhausted] at found
    cases found

theorem quotient_tree_at_some (state : EDFBucket)
    (seed : List GF128Bit.Word) (found : selectSeed state = some seed) :
    quotientTreeWork state =
      let children := construct state seed (select_sound state seed found)
      sourceQuotientBitCharge state seed +
        quotientTreeWork children.left + quotientTreeWork children.right := by
  rw [quotientTreeWork]
  split
  · rename_i exhausted
    rw [exhausted] at found
    cases found
  · rename_i other selected
    have same := Option.some.inj (selected.symm.trans found)
    subst other
    rfl

theorem quotient_tree_split_bound (state : EDFBucket) :
    quotientTreeWork state ≤
      (run state).splits * nodeCap (denote state.value).natDegree := by
  cases found : selectSeed state with
  | none =>
      rw [quotient_tree_at_none state found, run_at_none state found]
      exact Nat.zero_le _
  | some seed =>
      let children := construct state seed (select_sound state seed found)
      have left := quotient_tree_split_bound children.left
      have right := quotient_tree_split_bound children.right
      have localCost := source_quotient_bit_charge_le state seed
        (select_sound state seed found)
      have leftMono := Nat.mul_le_mul_left (run children.left).splits
        (node_cap_mono _ _ (Nat.le_of_lt children.left_strict))
      have rightMono := Nat.mul_le_mul_left (run children.right).splits
        (node_cap_mono _ _ (Nat.le_of_lt children.right_strict))
      rw [quotient_tree_at_some state seed found, run_at_some state seed found]
      change sourceQuotientBitCharge state seed + quotientTreeWork children.left +
          quotientTreeWork children.right ≤
        ((run children.left).splits + (run children.right).splits + 1) *
          nodeCap (denote state.value).natDegree
      nlinarith
  termination_by (denote state.value).natDegree
  decreasing_by
    all_goals first | exact children.left_strict | exact children.right_strict

theorem quotient_tree_degree_bound (state : EDFBucket) :
    quotientTreeWork state ≤
      ((denote state.value).natDegree - 1) * nodeCap (denote state.value).natDegree := by
  have splits := run_split_bound state
  exact (quotient_tree_split_bound state).trans
    (Nat.mul_le_mul_right _ (by omega :
      (run state).splits ≤ (denote state.value).natDegree - 1))

end Cryptopals.PolynomialCheckedSourceEdfQuotientBitWork63
