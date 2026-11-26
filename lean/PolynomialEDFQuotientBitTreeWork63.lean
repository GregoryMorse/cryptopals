import GF128WordDivisionBitWork63
import PolynomialEDFTreeQuotientCellWork63
import PolynomialEDFMonicTreeWork63

set_option autoImplicit false

namespace Cryptopals.PolynomialEDFQuotientBitTreeWork63

open GF128WordEDF GF128WordPolynomial GF128WordDivision
open GF128WordDivisionBitWork63 PolynomialEDFTreeCellWork63
open PolynomialEDFTreeQuotientCellWork63 PolynomialEDFMonicTreeWork63

/-- The charged quotient division constructs the executable right child. -/
theorem right_child_bit_result (state : EDFBucket) (power : Nat)
    (bit : Fin 128)
    (proper : ProperTraceSplit state.value state.nonempty state.degree power bit) :
    (divideWordsWithBitWork state.value
      (state.traceChildren power bit proper).1.value
      (state.traceChildren power bit proper).1.nonempty).quotient =
        (state.traceChildren power bit proper).2.value := by
  have result := divide_words_bit_result state.value
    (state.traceChildren power bit proper).1.value
    (state.traceChildren power bit proper).1.nonempty
  exact (congrArg Prod.fst result).trans
    (right_child_is_quotient state power bit proper).symm

/-- One successful split performs one extra quotient division. -/
def quotientBitCharge (state : EDFBucket) (power : Nat)
    (bit : Fin 128)
    (proper : ProperTraceSplit state.value state.nonempty state.degree power bit) :
    Nat :=
  (divideWordsWithBitWork state.value
    (state.traceChildren power bit proper).1.value
    (state.traceChildren power bit proper).1.nonempty).bitCharge

theorem quotient_bit_charge_le (state : EDFBucket) (power : Nat)
    (bit : Fin 128)
    (proper : ProperTraceSplit state.value state.nonempty state.degree power bit) :
    quotientBitCharge state power bit proper ≤
      state.value.length *
        ((state.value.length + 514) * BitCap) := by
  let children := state.traceChildren power bit proper
  have valid := state.traceChildren_spec power bit proper
  have parentLength := bucket_length_eq_degree_add_one state
  have leftLength := bucket_length_eq_degree_add_one children.1
  have leftStrict := valid.2.2.1
  change (denote children.1.value).natDegree <
    (denote state.value).natDegree at leftStrict
  have leftBound : children.1.value.length ≤ state.value.length := by omega
  have work := divide_words_bit_charge_le state.value
    children.1.value children.1.nonempty
  have cap := Nat.mul_le_mul_right BitCap
    (Nat.add_le_add_right leftBound 514)
  have scaled := Nat.mul_le_mul_left state.value.length cap
  exact work.trans scaled

def quotientNodeBitCost (state : EDFBucket) : Nat :=
  match found : firstProperTraceSplit state.value state.nonempty state.degree with
  | none => 0
  | some (power, bit) =>
      let proper := (firstProperTraceSplit_sound state.value state.nonempty
        state.degree power bit found).2
      quotientBitCharge state power bit proper

def quotientNodeBitCap (degree : Nat) : Nat :=
  (degree + 1) * ((degree + 1 + 514) * BitCap)

theorem quotient_node_bit_cap_mono (left right : Nat)
    (bound : left ≤ right) :
    quotientNodeBitCap left ≤ quotientNodeBitCap right := by
  unfold quotientNodeBitCap
  gcongr

theorem quotient_node_bit_cost_le (state : EDFBucket) :
    quotientNodeBitCost state ≤
      quotientNodeBitCap (denote state.value).natDegree := by
  unfold quotientNodeBitCost
  split
  · exact Nat.zero_le _
  · rename_i power bit found
    have charged := quotient_bit_charge_le state power bit
      ((firstProperTraceSplit_sound state.value state.nonempty
        state.degree power bit found).2)
    rw [bucket_length_eq_degree_add_one state] at charged
    exact charged

theorem tree_quotient_bit_charge_le (fuel : Nat) (state : EDFBucket) :
    treeNodeCost quotientNodeBitCost fuel state ≤
      quotientNodeBitCap (denote state.value).natDegree *
        (2 * (denote state.value).natDegree - 1) := by
  exact tree_node_cost_le quotientNodeBitCost quotientNodeBitCap
    quotient_node_bit_cost_le quotient_node_bit_cap_mono fuel state

end Cryptopals.PolynomialEDFQuotientBitTreeWork63
