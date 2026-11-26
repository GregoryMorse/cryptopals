import PolynomialEDFMonicTreeWork63

set_option autoImplicit false

namespace Cryptopals.PolynomialEDFScanOrderWork63

open GF128WordEDF GF128WordPolynomial GF128WordDivision
open PolynomialEDFTreeCellWork63 PolynomialEDFMonicTreeWork63

/-- A source-shaped count of list-cell visits and constructions in the
    finite power/bit schedule. It charges `range`, `filter`, `finRange`,
    `reverse`, each `map`, and each `flatMap` append; it is an abstract
    list-operation charge, not a claim about Lean library internals. -/
def scanOrderWithWork (size : Nat) : List (Nat × Fin 128) × Nat :=
  let powers := (List.range size).filter (0 < ·)
  let bits := (List.finRange 128).reverse
  (powers.flatMap fun power => bits.map fun bit => (power, bit),
    2 * size + 513 * powers.length + 384)

theorem scan_order_with_work_result (size : Nat) :
    (scanOrderWithWork size).1 = scanOrder size := by
  rfl

theorem scan_order_with_work_bound (size : Nat) :
    (scanOrderWithWork size).2 ≤ 515 * size + 384 := by
  have filtered : ((List.range size).filter (0 < ·)).length ≤ size := by
    simpa using (List.length_filter_le (0 < ·) (List.range size))
  unfold scanOrderWithWork
  dsimp
  omega

def nodeScanOrderCost (state : EDFBucket) : Nat :=
  (scanOrderWithWork ((trimWords state.value).length - 1)).2

theorem node_scan_order_cost_le (state : EDFBucket) :
    nodeScanOrderCost state ≤
      515 * (denote state.value).natDegree + 384 := by
  have width := bucket_length_eq_degree_add_one state
  have canonical := state.canonical
  unfold nodeScanOrderCost
  rw [canonical, width]
  simpa only [Nat.add_sub_cancel_right] using
    scan_order_with_work_bound (denote state.value).natDegree

theorem scan_order_tree_cost_le (fuel : Nat) (state : EDFBucket) :
    treeNodeCost nodeScanOrderCost fuel state ≤
      (515 * (denote state.value).natDegree + 384) *
        (2 * (denote state.value).natDegree - 1) := by
  apply tree_node_cost_le nodeScanOrderCost
    (fun degree => 515 * degree + 384)
  · exact node_scan_order_cost_le
  · intro left right bounded
    omega

end Cryptopals.PolynomialEDFScanOrderWork63
