import PolynomialCheckedSourceEdfAggregate63

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 10000

/-! Lift the checked EDF source tree's list work and quotient division bit
work separately through cached DDF buckets and square-free layers. -/
namespace Cryptopals.PolynomialCheckedSourceEdfUniformBitWork63

open GF128WordPolynomial GF128WordDivision
open SquareFreeSource63 PolynomialFactorPipeline63 PolynomialDdfDegreeBudget63
open PolynomialCheckedSourceEdfAppendWork63
open PolynomialCheckedSourceEdfQuotientBitWork63
open PolynomialCheckedSourceEdfAggregate63

def localBitCap (degree : Nat) : Nat :=
  1024 * sourceListedCap degree + (degree - 1) * nodeCap degree

private theorem source_listed_cap_mono (left right : Nat)
    (bound : left <= right) :
    sourceListedCap left <= sourceListedCap right := by
  unfold sourceListedCap
  gcongr

def bucketBitCharge (entry : DdfCachedLoop63.Entry)
    (classified : DdfCachedLoop63.Classified entry) : Nat :=
  let state := bucket entry classified
  1024 * sourceListedWork state + quotientTreeWork state

theorem bucket_bit_charge_le (entry : DdfCachedLoop63.Entry)
    (classified : DdfCachedLoop63.Classified entry)
    (degree : Nat) (small : entry.1.length - 1 <= degree) :
    bucketBitCharge entry classified <= localBitCap degree := by
  let state := bucket entry classified
  have stateDegree : (denote state.value).natDegree = entry.1.length - 1 := by
    change (denote entry.1).natDegree = entry.1.length - 1
    have canonicalLength := classified_length entry classified
    omega
  have listed := source_listed_work_le state
  have quotient := quotient_tree_degree_bound state
  rw [stateDegree] at listed quotient
  have listedBound := listed.trans (source_listed_cap_mono _ _ small)
  have quotientBound := quotient.trans
    (Nat.mul_le_mul (Nat.sub_le_sub_right small 1)
      (node_cap_mono _ _ small))
  unfold bucketBitCharge localBitCap
  exact Nat.add_le_add (Nat.mul_le_mul_left 1024 listedBound) quotientBound

def ddfBitCharges : (entries : List DdfCachedLoop63.Entry) ->
    (∀ entry ∈ entries, DdfCachedLoop63.Classified entry) -> Nat
  | [], _ => 0
  | entry :: rest, classified =>
      bucketBitCharge entry (classified entry List.mem_cons_self) +
        ddfBitCharges rest (fun later member =>
          classified later (List.mem_cons_of_mem entry member))

theorem ddf_bit_charges_le (entries : List DdfCachedLoop63.Entry)
    (classified : ∀ entry ∈ entries, DdfCachedLoop63.Classified entry)
    (degree : Nat) (weightBound : degreeWeight entries <= degree) :
    ddfBitCharges entries classified <= entries.length * localBitCap degree := by
  induction entries with
  | nil => simp [ddfBitCharges]
  | cons entry rest ih =>
      let later : ∀ e ∈ rest, DdfCachedLoop63.Classified e :=
        fun e member => classified e (List.mem_cons_of_mem entry member)
      have headSmall : entry.1.length - 1 <= degree := by
        simp only [degreeWeight] at weightBound
        omega
      have restSmall : degreeWeight rest <= degree := by
        simp only [degreeWeight] at weightBound
        omega
      have head := bucket_bit_charge_le entry
        (classified entry List.mem_cons_self) degree headSmall
      have tail := ih later restSmall
      simp only [ddfBitCharges, List.length_cons]
      calc
        _ <= localBitCap degree + rest.length * localBitCap degree :=
          Nat.add_le_add head tail
        _ = (rest.length + 1) * localBitCap degree := by ring

def layerBitCharges : (entries : List SquareFreeSource63.Entry) ->
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) -> Nat
  | [], _ => 0
  | entry :: rest, good =>
      let first := good entry List.mem_cons_self
      ddfBitCharges (DdfCachedLoop63.factorDegrees (stateFor entry first))
          (DdfCachedLoop63.total_classified (stateFor entry first)) +
        layerBitCharges rest (fun later member =>
          good later (List.mem_cons_of_mem entry member))

theorem layer_bit_charges_le (entries : List SquareFreeSource63.Entry)
    (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry)
    (degree : Nat)
    (weightBound : SquareFreeDegreeBudget63.weight entries <= degree) :
    layerBitCharges entries good <= bucketSum entries good * localBitCap degree := by
  induction entries with
  | nil => simp [layerBitCharges, bucketSum]
  | cons entry rest ih =>
      let first := good entry List.mem_cons_self
      let later : ∀ e ∈ rest, SquareFreeSource63.Good e :=
        fun e member => good e (List.mem_cons_of_mem entry member)
      have layerSmall : entry.1.length - 1 <= degree := by
        have localBound := PolynomialDdfSquareCellBudget63.layer_length_le_weight_add_one
          entry rest first
        omega
      have restSmall : SquareFreeDegreeBudget63.weight rest <= degree := by
        simp only [SquareFreeDegreeBudget63.weight] at weightBound
        omega
      have bucketWeight := layer_bucket_degree entry first
      have head := ddf_bit_charges_le
        (DdfCachedLoop63.factorDegrees (stateFor entry first))
        (DdfCachedLoop63.total_classified (stateFor entry first))
        degree (by rw [bucketWeight]; exact layerSmall)
      have tail := ih later restSmall
      simp only [layerBitCharges, bucketSum]
      calc
        _ <= (DdfCachedLoop63.factorDegrees (stateFor entry first)).length *
              localBitCap degree + bucketSum rest later * localBitCap degree :=
          Nat.add_le_add head tail
        _ = ((DdfCachedLoop63.factorDegrees (stateFor entry first)).length +
            bucketSum rest later) * localBitCap degree := by ring

def checkedSourceEdfBitCharge (input : SquareFreeSource63.Input) : Nat :=
  layerBitCharges (SquareFreeSource63.run input).entries
    (SquareFreeSource63.run_good input)

theorem checked_source_edf_bit_charge_le_degree
    (input : SquareFreeSource63.Input) :
    checkedSourceEdfBitCharge input <=
      2 * (denote input.value).natDegree *
        localBitCap (denote input.value).natDegree := by
  have layers := layer_bit_charges_le
    (SquareFreeSource63.run input).entries
    (SquareFreeSource63.run_good input)
    (denote input.value).natDegree
    (by rw [SquareFreeDegreeBudget63.run_weight])
  have buckets := total_buckets_le_twice_degree input
  exact layers.trans (Nat.mul_le_mul_right _ buckets)

end Cryptopals.PolynomialCheckedSourceEdfUniformBitWork63
