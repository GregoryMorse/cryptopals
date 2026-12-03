import EdfCubicExponentBuild63
import PolynomialCheckedSourceSelectorAggregateBitWork63

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 10000

/-! Count the division-free cubic-exponent construction at every actual
nonlinear EDF split, then across every cached DDF bucket and square-free layer. -/
namespace Cryptopals.EdfCubicExponentBuildAggregate63

open GF128WordPolynomial GF128WordDivision GF128WordEDF
open EdfSource63 EdfWork63 EdfProperGcd63
open SquareFreeSource63 PolynomialFactorPipeline63 PolynomialDdfDegreeBudget63
open PolynomialCheckedSourceEdfAggregate63
open PolynomialCheckedSourceSelectorAggregateBitWork63
open EdfCubicExponentBuild63

def selectorBuildCharge (state : EDFBucket) : Nat :=
  if size state = state.degree then 0
  else if state.degree = 1 then 0
  else buildBitCharge state.degree

theorem selector_build_charge_le (state : EDFBucket)
    (small : (denote state.value).natDegree <= 4) :
    selectorBuildCharge state <= 270848 := by
  have degreeLe := (dimensions_pass state).2.1
  have degreeSmall : state.degree <= 4 := by omega
  by_cases base : size state = state.degree
  · simp [selectorBuildCharge, base]
  · by_cases linear : state.degree = 1
    · simp [selectorBuildCharge, linear]
    · simpa [selectorBuildCharge, base, linear] using
        build_bit_charge_degree_four state.degree degreeSmall

theorem selector_build_charge_zero_at_none (state : EDFBucket)
    (exhausted : selectSeed state = none) :
    selectorBuildCharge state = 0 := by
  have base := (select_none_iff state).mp exhausted
  simp [selectorBuildCharge, size_eq_degree, base]

def treeBuildCharge (state : EDFBucket) : Nat :=
  match found : selectSeed state with
  | none => selectorBuildCharge state
  | some seed =>
      let children := construct state seed (select_sound state seed found)
      selectorBuildCharge state + treeBuildCharge children.left +
        treeBuildCharge children.right
  termination_by (denote state.value).natDegree
  decreasing_by
    · exact (construct state seed (select_sound state seed found)).left_strict
    · exact (construct state seed (select_sound state seed found)).right_strict

theorem tree_build_at_none (state : EDFBucket)
    (exhausted : selectSeed state = none) : treeBuildCharge state = 0 := by
  rw [treeBuildCharge]
  split
  · exact selector_build_charge_zero_at_none state exhausted
  · rename_i seed found
    rw [exhausted] at found
    cases found

theorem tree_build_at_some (state : EDFBucket) (seed : List GF128Bit.Word)
    (found : selectSeed state = some seed) :
    treeBuildCharge state =
      let children := construct state seed (select_sound state seed found)
      selectorBuildCharge state + treeBuildCharge children.left +
        treeBuildCharge children.right := by
  rw [treeBuildCharge]
  split
  · rename_i exhausted
    rw [exhausted] at found
    cases found
  · rename_i other selected
    have same := Option.some.inj (selected.symm.trans found)
    subst other
    rfl

theorem tree_build_charge_le_splits (state : EDFBucket)
    (small : (denote state.value).natDegree <= 4) :
    treeBuildCharge state <= (run state).splits * 270848 := by
  cases found : selectSeed state with
  | none =>
      rw [tree_build_at_none state found, run_at_none state found]
      exact Nat.zero_le _
  | some seed =>
      let children := construct state seed (select_sound state seed found)
      have left := tree_build_charge_le_splits children.left
        (Nat.le_of_lt children.left_strict |>.trans small)
      have right := tree_build_charge_le_splits children.right
        (Nat.le_of_lt children.right_strict |>.trans small)
      have head := selector_build_charge_le state small
      rw [tree_build_at_some state seed found, run_at_some state seed found]
      change selectorBuildCharge state + treeBuildCharge children.left +
          treeBuildCharge children.right <=
        ((run children.left).splits + (run children.right).splits + 1) * 270848
      nlinarith
  termination_by (denote state.value).natDegree
  decreasing_by
    all_goals first | exact children.left_strict | exact children.right_strict

theorem tree_build_charge_degree_four (state : EDFBucket)
    (small : (denote state.value).natDegree <= 4) :
    treeBuildCharge state <= 812544 := by
  have work := tree_build_charge_le_splits state small
  have splits := run_split_bound state
  have count : (run state).splits <= 3 := by omega
  have scaled := Nat.mul_le_mul_right 270848 count
  omega

def bucketBuildCharge (entry : DdfCachedLoop63.Entry)
    (classified : DdfCachedLoop63.Classified entry) : Nat :=
  treeBuildCharge (bucket entry classified)

theorem bucket_build_charge_le (entry : DdfCachedLoop63.Entry)
    (classified : DdfCachedLoop63.Classified entry)
    (small : entry.1.length - 1 <= 4) :
    bucketBuildCharge entry classified <= 812544 := by
  let state := bucket entry classified
  have stateDegree : (denote state.value).natDegree = entry.1.length - 1 := by
    change (denote entry.1).natDegree = entry.1.length - 1
    have canonicalLength := classified_length entry classified
    omega
  exact tree_build_charge_degree_four state (by omega)

def ddfBuildCharges : (entries : List DdfCachedLoop63.Entry) ->
    ((entry : DdfCachedLoop63.Entry) -> List.Mem entry entries ->
      DdfCachedLoop63.Classified entry) -> Nat
  | [], _ => 0
  | entry :: rest, classified =>
      bucketBuildCharge entry (classified entry List.mem_cons_self) +
        ddfBuildCharges rest (fun later member =>
          classified later (List.mem_cons_of_mem entry member))

theorem ddf_build_charges_le (entries : List DdfCachedLoop63.Entry)
    (classified : (entry : DdfCachedLoop63.Entry) -> List.Mem entry entries ->
      DdfCachedLoop63.Classified entry)
    (weightBound : degreeWeight entries <= 4) :
    ddfBuildCharges entries classified <= entries.length * 812544 := by
  induction entries with
  | nil => simp [ddfBuildCharges]
  | cons entry rest ih =>
      let later : (e : DdfCachedLoop63.Entry) -> List.Mem e rest ->
          DdfCachedLoop63.Classified e :=
        fun e member => classified e (List.mem_cons_of_mem entry member)
      have headSmall : entry.1.length - 1 <= 4 := by
        simp only [degreeWeight] at weightBound
        omega
      have restSmall : degreeWeight rest <= 4 := by
        simp only [degreeWeight] at weightBound
        omega
      have head := bucket_build_charge_le entry
        (classified entry List.mem_cons_self) headSmall
      have tail := ih later restSmall
      simp only [ddfBuildCharges, List.length_cons]
      calc
        _ <= 812544 + rest.length * 812544 := Nat.add_le_add head tail
        _ = (rest.length + 1) * 812544 := by ring

def layerBuildCharges : (entries : List SquareFreeSource63.Entry) ->
    ((entry : SquareFreeSource63.Entry) -> List.Mem entry entries ->
      SquareFreeSource63.Good entry) -> Nat
  | [], _ => 0
  | entry :: rest, good =>
      let first := good entry List.mem_cons_self
      ddfBuildCharges (DdfCachedLoop63.factorDegrees (stateFor entry first))
          (DdfCachedLoop63.total_classified (stateFor entry first)) +
        layerBuildCharges rest (fun later member =>
          good later (List.mem_cons_of_mem entry member))

theorem layer_build_charges_le (entries : List SquareFreeSource63.Entry)
    (good : (entry : SquareFreeSource63.Entry) -> List.Mem entry entries ->
      SquareFreeSource63.Good entry)
    (weightBound : SquareFreeDegreeBudget63.weight entries <= 4) :
    layerBuildCharges entries good <= bucketSum entries good * 812544 := by
  induction entries with
  | nil => simp [layerBuildCharges, bucketSum]
  | cons entry rest ih =>
      let first := good entry List.mem_cons_self
      let later : (e : SquareFreeSource63.Entry) -> List.Mem e rest ->
          SquareFreeSource63.Good e :=
        fun e member => good e (List.mem_cons_of_mem entry member)
      have layerSmall : entry.1.length - 1 <= 4 := by
        have localBound := PolynomialDdfSquareCellBudget63.layer_length_le_weight_add_one
          entry rest first
        omega
      have restSmall : SquareFreeDegreeBudget63.weight rest <= 4 := by
        simp only [SquareFreeDegreeBudget63.weight] at weightBound
        omega
      have bucketWeight := layer_bucket_degree entry first
      have head := ddf_build_charges_le
        (DdfCachedLoop63.factorDegrees (stateFor entry first))
        (DdfCachedLoop63.total_classified (stateFor entry first))
        (by rw [bucketWeight]; exact layerSmall)
      have tail := ih later restSmall
      simp only [layerBuildCharges, bucketSum]
      calc
        _ <= (DdfCachedLoop63.factorDegrees (stateFor entry first)).length *
              812544 + bucketSum rest later * 812544 := Nat.add_le_add head tail
        _ = ((DdfCachedLoop63.factorDegrees (stateFor entry first)).length +
              bucketSum rest later) * 812544 := by ring

def checkedBuildCharge (input : SquareFreeSource63.Input) : Nat :=
  layerBuildCharges (SquareFreeSource63.run input).entries
    (SquareFreeSource63.run_good input)

theorem checked_build_charge_degree_four (input : SquareFreeSource63.Input)
    (small : (denote input.value).natDegree <= 4) :
    checkedBuildCharge input <= 6500352 := by
  have layers := layer_build_charges_le
    (SquareFreeSource63.run input).entries
    (SquareFreeSource63.run_good input)
    (by rw [SquareFreeDegreeBudget63.run_weight]; exact small)
  have buckets := total_buckets_le_twice_degree input
  change bucketSum (SquareFreeSource63.run input).entries
      (SquareFreeSource63.run_good input) <=
        2 * (denote input.value).natDegree at buckets
  have count : bucketSum (SquareFreeSource63.run input).entries
      (SquareFreeSource63.run_good input) <= 8 := by omega
  have scaled := Nat.mul_le_mul_right 812544 count
  exact layers.trans (scaled.trans (by decide +kernel))

end Cryptopals.EdfCubicExponentBuildAggregate63
