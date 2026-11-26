import PolynomialEDFTreeCellWork63
import GF128WordGCDCellWork63

set_option autoImplicit false

namespace Cryptopals.PolynomialEDFTreeQuotientCellWork63

open GF128WordEDF GF128WordPolynomial GF128WordDivision
open GF128WordGCDCellWork63 PolynomialEDFTreeCellWork63
open PolynomialEDFScanCellWork63

/-- The extra manual division used to construct the right child of a proper
    EDF split. The left child is exactly its divisor. -/
def quotientCells (state : EDFBucket) (power : Nat) (bit : Fin 128)
    (proper : ProperTraceSplit state.value state.nonempty state.degree power bit) :
    Nat :=
  let children := state.traceChildren power bit proper
  divisionCells state.value children.1.value children.1.nonempty

theorem right_child_is_quotient (state : EDFBucket) (power : Nat)
    (bit : Fin 128)
    (proper : ProperTraceSplit state.value state.nonempty state.degree power bit) :
    (state.traceChildren power bit proper).2.value =
      (divideWords state.value (state.traceChildren power bit proper).1.value
        (state.traceChildren power bit proper).1.nonempty).1 := by
  rfl

theorem quotient_cells_le (state : EDFBucket) (power : Nat)
    (bit : Fin 128)
    (proper : ProperTraceSplit state.value state.nonempty state.degree power bit) :
    quotientCells state power bit proper ≤
      state.value.length *
        (state.value.length * state.value.length +
          2 * state.value.length + 1) := by
  let children := state.traceChildren power bit proper
  have valid := state.traceChildren_spec power bit proper
  have parentLength := bucket_length_eq_degree_add_one state
  have leftLength := bucket_length_eq_degree_add_one children.1
  have leftStrict := valid.2.2.1
  change (denote children.1.value).natDegree <
    (denote state.value).natDegree at leftStrict
  have leftBound : children.1.value.length ≤ state.value.length := by omega
  exact division_cells_le state.value children.1.value children.1.nonempty
    state.value.length (Nat.le_refl _) leftBound

def quotientNodeCap (degree : Nat) : Nat :=
  (degree + 1) *
    ((degree + 1) * (degree + 1) + 2 * (degree + 1) + 1)

theorem quotient_node_cap_mono (left right : Nat) (bound : left ≤ right) :
    quotientNodeCap left ≤ quotientNodeCap right := by
  unfold quotientNodeCap
  gcongr

def nodeWithQuotientCap (degree : Nat) : Nat :=
  nodeCellCap degree + quotientNodeCap degree

theorem node_with_quotient_cap_mono (left right : Nat)
    (bound : left ≤ right) :
    nodeWithQuotientCap left ≤ nodeWithQuotientCap right := by
  exact Nat.add_le_add (node_cell_cap_mono left right bound)
    (quotient_node_cap_mono left right bound)

theorem scan_and_quotient_le_node_cap (state : EDFBucket)
    (power : Nat) (bit : Fin 128)
    (proper : ProperTraceSplit state.value state.nonempty state.degree power bit) :
    (scanWithCellBudget state).2 + quotientCells state power bit proper ≤
      nodeWithQuotientCap (denote state.value).natDegree := by
  have scan := scan_cell_budget_le_node_cap state
  have quotient := quotient_cells_le state power bit proper
  rw [bucket_length_eq_degree_add_one state] at quotient
  exact Nat.add_le_add scan quotient

/-- Source-shaped finite EDF recursion including the division that forms each
    right child after a successful split. -/
def treeWithQuotientBudget : Nat → EDFBucket → Nat
  | 0, _ => 0
  | fuel + 1, state =>
      match found : firstProperTraceSplit state.value state.nonempty state.degree with
      | none => (scanWithCellBudget state).2
      | some (power, bit) =>
          let proper := (firstProperTraceSplit_sound state.value state.nonempty
            state.degree power bit found).2
          let children := state.traceChildren power bit proper
          (scanWithCellBudget state).2 + quotientCells state power bit proper +
            treeWithQuotientBudget fuel children.1 +
            treeWithQuotientBudget fuel children.2

theorem tree_with_quotient_budget_le (fuel : Nat) (state : EDFBucket) :
    treeWithQuotientBudget fuel state ≤
      nodeWithQuotientCap (denote state.value).natDegree *
        (2 * (denote state.value).natDegree - 1) := by
  induction fuel generalizing state with
  | zero => simp [treeWithQuotientBudget]
  | succ fuel ih =>
      unfold treeWithQuotientBudget
      split
      · have root := scan_cell_budget_le_node_cap state
        have degreePositive := state.positiveDegree
        have nodeBound : nodeCellCap (denote state.value).natDegree ≤
            nodeWithQuotientCap (denote state.value).natDegree :=
          Nat.le_add_right _ _
        exact (root.trans nodeBound).trans
          (Nat.le_mul_of_pos_right _ (by omega))
      · rename_i power bit found
        let proper := (firstProperTraceSplit_sound state.value state.nonempty
          state.degree power bit found).2
        let children := state.traceChildren power bit proper
        have valid := state.traceChildren_spec power bit proper
        have leftNonzero : denote children.1.value ≠ 0 :=
          denote_nonzero_of_trim_nonempty _ children.1.nonempty
        have rightNonzero : denote children.2.value ≠ 0 :=
          denote_nonzero_of_trim_nonempty _ children.2.nonempty
        let a := (denote children.1.value).natDegree
        let b := (denote children.2.value).natDegree
        let D := (denote state.value).natDegree
        have degreeSum : D = a + b := by
          dsimp [D, a, b]
          rw [← valid.2.1]
          exact Polynomial.natDegree_mul leftNonzero rightNonzero
        have aPositive : 0 < a := children.1.positiveDegree
        have bPositive : 0 < b := children.2.positiveDegree
        have leftWork := ih children.1
        have rightWork := ih children.2
        have leftCap : nodeWithQuotientCap a ≤ nodeWithQuotientCap D :=
          node_with_quotient_cap_mono a D (by omega)
        have rightCap : nodeWithQuotientCap b ≤ nodeWithQuotientCap D :=
          node_with_quotient_cap_mono b D (by omega)
        have leftBound : treeWithQuotientBudget fuel children.1 ≤
            nodeWithQuotientCap D * (2 * a - 1) :=
          leftWork.trans (Nat.mul_le_mul_right _ leftCap)
        have rightBound : treeWithQuotientBudget fuel children.2 ≤
            nodeWithQuotientCap D * (2 * b - 1) :=
          rightWork.trans (Nat.mul_le_mul_right _ rightCap)
        have root := scan_and_quotient_le_node_cap state power bit proper
        have nodeCount : 1 + (2 * a - 1) + (2 * b - 1) =
            2 * D - 1 := by omega
        change (scanWithCellBudget state).2 +
            quotientCells state power bit proper +
              treeWithQuotientBudget fuel children.1 +
                treeWithQuotientBudget fuel children.2 ≤
          nodeWithQuotientCap D * (2 * D - 1)
        calc
          _ ≤ nodeWithQuotientCap D +
              nodeWithQuotientCap D * (2 * a - 1) +
                nodeWithQuotientCap D * (2 * b - 1) :=
            Nat.add_le_add (Nat.add_le_add root leftBound) rightBound
          _ = nodeWithQuotientCap D *
              (1 + (2 * a - 1) + (2 * b - 1)) := by
            simp [Nat.mul_add, Nat.add_assoc]
          _ = _ := by rw [nodeCount]

end Cryptopals.PolynomialEDFTreeQuotientCellWork63
