import PolynomialEDFScanOrderWork63

set_option autoImplicit false

namespace Cryptopals.PolynomialEDFPredicateListWork63

open GF128WordEDF GF128WordPolynomial GF128WordDivision GF128WordGCD
open GF128WordTrace
open PolynomialEDFScanCount63 PolynomialEDFTreeDivisionWork63
open PolynomialEDFTreeCellWork63 PolynomialEDFMonicTreeWork63
open PolynomialEDFScanOrderWork63

/-- A monic trace gcd has no more canonical coefficients than its modulus. -/
theorem trace_split_length_le (modulus : List GF128WordEDF.Word)
    (nonempty : trimWords modulus ≠ []) (degree power : Nat)
    (bit : Fin 128) :
    (traceSplitWords modulus nonempty degree power bit).length ≤
      (trimWords modulus).length := by
  let split := traceSplitWords modulus nonempty degree power bit
  let trace := traceModWords modulus (basisMonomialWords power bit)
    nonempty (128 * degree)
  have splitCanonical : trimWords split = split :=
    monicGcdWords_canonical modulus trace
  have splitNonempty : trimWords split ≠ [] :=
    monicGcdWords_trim_nonempty_of_left modulus trace nonempty
  have splitLength := canonical_length_eq_degree_add_one split splitNonempty
  rw [splitCanonical] at splitLength
  have modulusLength := canonical_length_eq_degree_add_one modulus nonempty
  rw [denote_trimWords] at modulusLength
  have modulusNonzero : denote modulus ≠ 0 :=
    denote_nonzero_of_trim_nonempty modulus nonempty
  have splitDivides : denote split ∣ denote modulus :=
    (monicGcdWords_universal modulus trace).1
  have degreeBound := Polynomial.natDegree_le_of_dvd
    splitDivides modulusNonzero
  rw [splitLength, modulusLength]
  omega

/-- Upper charge for one tested predicate: a scan-list visit, two result
    length traversals, and one trim plus length of the canonical modulus.
    The latter is charged as three visits/constructions per coefficient. -/
def predicateListCost (state : EDFBucket) (pair : Nat × Fin 128) : Nat :=
  1 + 2 * (traceSplitWords state.value state.nonempty state.degree
    pair.1 pair.2).length + 3 * state.value.length

theorem predicate_list_cost_le (state : EDFBucket)
    (pair : Nat × Fin 128) :
    predicateListCost state pair ≤ 5 * state.value.length + 1 := by
  have bound := trace_split_length_le state.value state.nonempty
    state.degree pair.1 pair.2
  rw [state.canonical] at bound
  unfold predicateListCost
  omega

def scanPredicateListWork (state : EDFBucket) :
    Option (Nat × Fin 128) × Nat :=
  findWithCost
    (fun pair => decide
      (1 < (traceSplitWords state.value state.nonempty state.degree
        pair.1 pair.2).length ∧
       (traceSplitWords state.value state.nonempty state.degree
        pair.1 pair.2).length < (trimWords state.value).length))
    (predicateListCost state)
    (scanOrder ((trimWords state.value).length - 1))

theorem scan_predicate_list_work_result (state : EDFBucket) :
    (scanPredicateListWork state).1 =
      firstProperTraceSplit state.value state.nonempty state.degree := by
  exact findWithCost_result _ _ _

theorem scan_predicate_list_work_le (state : EDFBucket) :
    (scanPredicateListWork state).2 ≤
      (5 * state.value.length + 1) * (scanWithCount state).2 := by
  exact findWithCost_bound _ _ _ _
    (fun pair _ => predicate_list_cost_le state pair)

theorem node_predicate_list_work_le (state : EDFBucket) :
    (scanPredicateListWork state).2 ≤
      (5 * ((denote state.value).natDegree + 1) + 1) *
        (128 * (denote state.value).natDegree) := by
  have width := bucket_length_eq_degree_add_one state
  have count := scanWithCount_work state
  have bound := scan_predicate_list_work_le state
  rw [width] at bound
  exact bound.trans (Nat.mul_le_mul_left _ count)

/-- Per-node schedule, initial canonical trim/length, and predicate list
    traversal charge. This does not include trace arithmetic or GCD work. -/
def nodeSchedulePredicateCost (state : EDFBucket) : Nat :=
  nodeScanOrderCost state + 3 * state.value.length +
    (scanPredicateListWork state).2

def nodeSchedulePredicateCap (degree : Nat) : Nat :=
  515 * degree + 384 + 3 * (degree + 1) +
    (5 * (degree + 1) + 1) * (128 * degree)

theorem node_schedule_predicate_cost_le (state : EDFBucket) :
    nodeSchedulePredicateCost state ≤
      nodeSchedulePredicateCap (denote state.value).natDegree := by
  have schedule := node_scan_order_cost_le state
  have predicate := node_predicate_list_work_le state
  have width := bucket_length_eq_degree_add_one state
  unfold nodeSchedulePredicateCost nodeSchedulePredicateCap
  rw [width]
  omega

theorem node_schedule_predicate_cap_mono (left right : Nat)
    (bounded : left ≤ right) :
    nodeSchedulePredicateCap left ≤ nodeSchedulePredicateCap right := by
  unfold nodeSchedulePredicateCap
  gcongr

theorem schedule_predicate_tree_cost_le (fuel : Nat)
    (state : EDFBucket) :
    treeNodeCost nodeSchedulePredicateCost fuel state ≤
      nodeSchedulePredicateCap (denote state.value).natDegree *
        (2 * (denote state.value).natDegree - 1) := by
  apply tree_node_cost_le nodeSchedulePredicateCost nodeSchedulePredicateCap
  · exact node_schedule_predicate_cost_le
  · exact node_schedule_predicate_cap_mono

end Cryptopals.PolynomialEDFPredicateListWork63
