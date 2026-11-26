import PolynomialEDFScanCellWork63
import PolynomialEDFBucketDegree63

set_option autoImplicit false

namespace Cryptopals.PolynomialEDFTreeCellWork63

open GF128WordEDF GF128WordPolynomial GF128WordDivision
open PolynomialEDFScanCellWork63 PolynomialEDFBucketDegree63

def numericCellCap (width traceSteps : Nat) : Nat :=
  width * (width * width + 2 * width + 1) +
  traceSteps * ((2 * width) *
    (width * (2 * width) + 4 * width + 1)) +
  width * (width * (width * width + 2 * width + 1))

theorem numeric_cell_cap_mono (width₁ width₂ steps₁ steps₂ : Nat)
    (widthBound : width₁ ≤ width₂) (stepsBound : steps₁ ≤ steps₂) :
    numericCellCap width₁ steps₁ ≤ numericCellCap width₂ steps₂ := by
  unfold numericCellCap
  gcongr

theorem bucket_length_eq_degree_add_one (state : EDFBucket) :
    state.value.length = (denote state.value).natDegree + 1 := by
  have exact := canonical_length_eq_degree_add_one state.value state.nonempty
  rw [state.canonical] at exact
  exact exact

theorem candidate_cell_cap_le_degree (state : EDFBucket) :
    candidateCellCap state ≤
      numericCellCap ((denote state.value).natDegree + 1)
        (128 * (denote state.value).natDegree) := by
  have widthEq := bucket_length_eq_degree_add_one state
  have degreeBound := bucket_degree_le_natDegree state
  have stepBound : 128 * state.degree ≤
      128 * (denote state.value).natDegree := by omega
  have cap := numeric_cell_cap_mono state.value.length
    ((denote state.value).natDegree + 1)
    (128 * state.degree) (128 * (denote state.value).natDegree)
    (by omega) stepBound
  simpa only [candidateCellCap, numericCellCap] using cap

def nodeCellCap (degree : Nat) : Nat :=
  (2 * numericCellCap (degree + 1) (128 * degree)) * (128 * degree)

theorem node_cell_cap_mono (left right : Nat) (bound : left ≤ right) :
    nodeCellCap left ≤ nodeCellCap right := by
  have cap := numeric_cell_cap_mono (left + 1) (right + 1)
    (128 * left) (128 * right) (by omega) (by omega)
  unfold nodeCellCap
  exact Nat.mul_le_mul (Nat.mul_le_mul_left 2 cap) (by omega)

theorem scan_cell_budget_le_node_cap (state : EDFBucket) :
    (scanWithCellBudget state).2 ≤
      nodeCellCap (denote state.value).natDegree := by
  have scan := scan_with_cell_budget_le state
  have cap := candidate_cell_cap_le_degree state
  have scaled := Nat.mul_le_mul_right
    (128 * (denote state.value).natDegree)
    (Nat.mul_le_mul_left 2 cap)
  exact scan.trans scaled

/-- The same finite binary recursion as executable EDF, charging every node's
    first-match scan in coefficient-list visits. -/
def treeCellBudget : Nat → EDFBucket → Nat
  | 0, _ => 0
  | fuel + 1, state =>
      match found : firstProperTraceSplit state.value state.nonempty state.degree with
      | none => (scanWithCellBudget state).2
      | some (power, bit) =>
          let proper := (firstProperTraceSplit_sound state.value state.nonempty
            state.degree power bit found).2
          let children := state.traceChildren power bit proper
          (scanWithCellBudget state).2 +
            treeCellBudget fuel children.1 +
            treeCellBudget fuel children.2

/-- An EDF tree with root polynomial degree `D` visits fewer than `2D` nodes.
    This theorem charges all tested candidates at each such node. -/
theorem tree_cell_budget_le (fuel : Nat) (state : EDFBucket) :
    treeCellBudget fuel state ≤
      nodeCellCap (denote state.value).natDegree *
        (2 * (denote state.value).natDegree - 1) := by
  induction fuel generalizing state with
  | zero => simp [treeCellBudget]
  | succ fuel ih =>
      unfold treeCellBudget
      split
      · have root := scan_cell_budget_le_node_cap state
        have degreePositive := state.positiveDegree
        exact root.trans (Nat.le_mul_of_pos_right _ (by omega))
      · rename_i power bit found
        let children := state.traceChildren power bit
          (firstProperTraceSplit_sound state.value state.nonempty
            state.degree power bit found).2
        have valid := state.traceChildren_spec power bit
          (firstProperTraceSplit_sound state.value state.nonempty
            state.degree power bit found).2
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
        have leftCap : nodeCellCap a ≤ nodeCellCap D :=
          node_cell_cap_mono a D (by omega)
        have rightCap : nodeCellCap b ≤ nodeCellCap D :=
          node_cell_cap_mono b D (by omega)
        have leftBound : treeCellBudget fuel children.1 ≤
            nodeCellCap D * (2 * a - 1) :=
          leftWork.trans (Nat.mul_le_mul_right _ leftCap)
        have rightBound : treeCellBudget fuel children.2 ≤
            nodeCellCap D * (2 * b - 1) :=
          rightWork.trans (Nat.mul_le_mul_right _ rightCap)
        have root := scan_cell_budget_le_node_cap state
        have nodeCount : 1 + (2 * a - 1) + (2 * b - 1) =
            2 * D - 1 := by omega
        change (scanWithCellBudget state).2 +
            treeCellBudget fuel children.1 +
              treeCellBudget fuel children.2 ≤
          nodeCellCap D * (2 * D - 1)
        calc
          _ ≤ nodeCellCap D +
              nodeCellCap D * (2 * a - 1) +
                nodeCellCap D * (2 * b - 1) :=
            Nat.add_le_add (Nat.add_le_add root leftBound) rightBound
          _ = nodeCellCap D *
              (1 + (2 * a - 1) + (2 * b - 1)) := by
            simp [Nat.mul_add, Nat.add_assoc]
          _ = _ := by rw [nodeCount]

end Cryptopals.PolynomialEDFTreeCellWork63
