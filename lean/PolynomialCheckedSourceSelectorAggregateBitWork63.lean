import PolynomialCheckedSourceSelectorBitWork63
import PolynomialCheckedSourceEdfAggregate63

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 10000

/-! Sum the checked source selector-tree field charge over every computed
cached-DDF bucket in every computed square-free layer. -/
namespace Cryptopals.PolynomialCheckedSourceSelectorAggregateBitWork63

open GF128WordPolynomial GF128WordDivision
open SquareFreeSource63 PolynomialFactorPipeline63 PolynomialDdfDegreeBudget63
open PolynomialCheckedSourceEdfAggregate63
open PolynomialCheckedSourceSelectorBitWork63

def bucketSelectorCharge (entry : DdfCachedLoop63.Entry)
    (classified : DdfCachedLoop63.Classified entry) : Nat :=
  selectorTreeCharge (bucket entry classified)

theorem bucket_selector_charge_le (entry : DdfCachedLoop63.Entry)
    (classified : DdfCachedLoop63.Classified entry)
    (small : entry.1.length - 1 ≤ 4) :
    bucketSelectorCharge entry classified ≤ 317756595164160 := by
  let state := bucket entry classified
  have stateDegree : (denote state.value).natDegree = entry.1.length - 1 := by
    change (denote entry.1).natDegree = entry.1.length - 1
    have canonicalLength := classified_length entry classified
    omega
  exact selector_tree_degree_four_numeric state (by omega)

def ddfSelectorCharges : (entries : List DdfCachedLoop63.Entry) →
    (∀ entry ∈ entries, DdfCachedLoop63.Classified entry) → Nat
  | [], _ => 0
  | entry :: rest, classified =>
      bucketSelectorCharge entry (classified entry List.mem_cons_self) +
        ddfSelectorCharges rest (fun later member =>
          classified later (List.mem_cons_of_mem entry member))

theorem ddf_selector_charges_le (entries : List DdfCachedLoop63.Entry)
    (classified : ∀ entry ∈ entries, DdfCachedLoop63.Classified entry)
    (weightBound : degreeWeight entries ≤ 4) :
    ddfSelectorCharges entries classified ≤
      entries.length * 317756595164160 := by
  induction entries with
  | nil => simp [ddfSelectorCharges]
  | cons entry rest ih =>
      let later : ∀ e ∈ rest, DdfCachedLoop63.Classified e :=
        fun e member => classified e (List.mem_cons_of_mem entry member)
      have headSmall : entry.1.length - 1 ≤ 4 := by
        simp only [degreeWeight] at weightBound
        omega
      have restSmall : degreeWeight rest ≤ 4 := by
        simp only [degreeWeight] at weightBound
        omega
      have head := bucket_selector_charge_le entry
        (classified entry List.mem_cons_self) headSmall
      have tail := ih later restSmall
      simp only [ddfSelectorCharges, List.length_cons]
      calc
        _ ≤ 317756595164160 + rest.length * 317756595164160 :=
          Nat.add_le_add head tail
        _ = (rest.length + 1) * 317756595164160 := by ring

def layerSelectorCharges : (entries : List SquareFreeSource63.Entry) →
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) → Nat
  | [], _ => 0
  | entry :: rest, good =>
      let first := good entry List.mem_cons_self
      ddfSelectorCharges (DdfCachedLoop63.factorDegrees (stateFor entry first))
          (DdfCachedLoop63.total_classified (stateFor entry first)) +
        layerSelectorCharges rest (fun later member =>
          good later (List.mem_cons_of_mem entry member))

theorem layer_selector_charges_le (entries : List SquareFreeSource63.Entry)
    (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry)
    (weightBound : SquareFreeDegreeBudget63.weight entries ≤ 4) :
    layerSelectorCharges entries good ≤
      bucketSum entries good * 317756595164160 := by
  induction entries with
  | nil => simp [layerSelectorCharges, bucketSum]
  | cons entry rest ih =>
      let first := good entry List.mem_cons_self
      let later : ∀ e ∈ rest, SquareFreeSource63.Good e :=
        fun e member => good e (List.mem_cons_of_mem entry member)
      have layerSmall : entry.1.length - 1 ≤ 4 := by
        have localBound := PolynomialDdfSquareCellBudget63.layer_length_le_weight_add_one
          entry rest first
        omega
      have restSmall : SquareFreeDegreeBudget63.weight rest ≤ 4 := by
        simp only [SquareFreeDegreeBudget63.weight] at weightBound
        omega
      have bucketWeight := layer_bucket_degree entry first
      have head := ddf_selector_charges_le
        (DdfCachedLoop63.factorDegrees (stateFor entry first))
        (DdfCachedLoop63.total_classified (stateFor entry first))
        (by rw [bucketWeight]; exact layerSmall)
      have tail := ih later restSmall
      simp only [layerSelectorCharges, bucketSum]
      calc
        _ ≤ (DdfCachedLoop63.factorDegrees (stateFor entry first)).length *
              317756595164160 + bucketSum rest later * 317756595164160 :=
          Nat.add_le_add head tail
        _ = ((DdfCachedLoop63.factorDegrees (stateFor entry first)).length +
              bucketSum rest later) * 317756595164160 := by ring

def checkedSourceSelectorBitCharge (input : SquareFreeSource63.Input) : Nat :=
  layerSelectorCharges (SquareFreeSource63.run input).entries
    (SquareFreeSource63.run_good input)

theorem checked_source_selector_bit_charge_le_degree_four
    (input : SquareFreeSource63.Input)
    (degreeBound : (denote input.value).natDegree ≤ 4) :
    checkedSourceSelectorBitCharge input ≤ 2542052761313280 := by
  have layers := layer_selector_charges_le
    (SquareFreeSource63.run input).entries
    (SquareFreeSource63.run_good input)
    (by rw [SquareFreeDegreeBudget63.run_weight]; exact degreeBound)
  have buckets := total_buckets_le_twice_degree input
  change bucketSum (SquareFreeSource63.run input).entries
      (SquareFreeSource63.run_good input) ≤
        2 * (denote input.value).natDegree at buckets
  have count : bucketSum (SquareFreeSource63.run input).entries
      (SquareFreeSource63.run_good input) ≤ 8 := by omega
  have scaled := Nat.mul_le_mul_right 317756595164160 count
  exact layers.trans (scaled.trans (by decide +kernel))

end Cryptopals.PolynomialCheckedSourceSelectorAggregateBitWork63
