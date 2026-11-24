import PolynomialEDFBucketDegree63
import PolynomialEDFTreeCost63

set_option autoImplicit false

namespace Cryptopals.PolynomialEDFTreeDivisionWork63
open GF128WordEDF GF128WordPolynomial GF128WordDivision
open PolynomialEDFScanCount63 PolynomialEDFTreeCost63
open PolynomialEDFBucketDegree63 PolynomialEDFCandidateWork63

/-- First-match search instrumented with an arbitrary nonnegative cost for
    every tested candidate. -/
def findWithCost {α : Type} (predicate : α → Bool) (cost : α → Nat) :
    List α → Option α × Nat
  | [] => (none, 0)
  | value :: rest =>
      if predicate value then (some value, cost value)
      else
        let later := findWithCost predicate cost rest
        (later.1, cost value + later.2)

theorem findWithCost_result {α : Type} (predicate : α → Bool)
    (cost : α → Nat) (values : List α) :
    (findWithCost predicate cost values).1 = values.find? predicate := by
  induction values with
  | nil => rfl
  | cons value rest inductionHypothesis =>
      by_cases accepted : predicate value = true
      · simp [findWithCost, accepted]
      · simp [findWithCost, accepted, inductionHypothesis]

theorem findWithCost_bound {α : Type} (predicate : α → Bool)
    (cost : α → Nat) (values : List α) (cap : Nat)
    (bounded : ∀ value ∈ values, cost value ≤ cap) :
    (findWithCost predicate cost values).2 ≤
      cap * (findWithCount predicate values).2 := by
  induction values with
  | nil => simp [findWithCost, findWithCount]
  | cons value rest inductionHypothesis =>
      have head := bounded value (by simp)
      have tail : ∀ item ∈ rest, cost item ≤ cap := by
        intro item present
        exact bounded item (by simp [present])
      have later := inductionHypothesis tail
      by_cases accepted : predicate value = true
      · simpa [findWithCost, findWithCount, accepted] using head
      · simpa [findWithCost, findWithCount, accepted, Nat.mul_add,
          Nat.add_comm, Nat.add_left_comm, Nat.add_assoc] using
            (Nat.add_le_add head later)

/-- The executable predicate contains two syntactic trace occurrences. Charge
    each tested candidate twice the manual single-trace division count. -/
def scanWithDivisionBudget (state : EDFBucket) :
    Option (Nat × Fin 128) × Nat :=
  findWithCost
    (fun pair => decide
      (1 < (traceSplitWords state.value state.nonempty state.degree
        pair.1 pair.2).length ∧
       (traceSplitWords state.value state.nonempty state.degree
        pair.1 pair.2).length < (trimWords state.value).length))
    (fun pair => 2 * (candidateWithDivisionCount state pair.1 pair.2).2)
    (scanOrder ((trimWords state.value).length - 1))

theorem scanWithDivisionBudget_result (state : EDFBucket) :
    (scanWithDivisionBudget state).1 =
      firstProperTraceSplit state.value state.nonempty state.degree := by
  exact findWithCost_result _ _ _

theorem scanWithDivisionBudget_bound (state : EDFBucket) :
    (scanWithDivisionBudget state).2 ≤
      (2 * (1 + 129 * (denote state.value).natDegree)) *
        (scanWithCount state).2 := by
  have bounded : ∀ pair ∈ scanOrder ((trimWords state.value).length - 1),
      2 * (candidateWithDivisionCount state pair.1 pair.2).2 ≤
        2 * (1 + 129 * (denote state.value).natDegree) := by
    intro pair _
    exact Nat.mul_le_mul_left 2
      (candidate_divisions_le_degree state pair.1 pair.2)
  exact findWithCost_bound _ _ _ _ bounded

def treeDivisionBudget : Nat → EDFBucket → Nat
  | 0, _ => 0
  | fuel + 1, state =>
      match found : firstProperTraceSplit state.value state.nonempty state.degree with
      | none => (scanWithDivisionBudget state).2
      | some (power, bit) =>
          let proper := (firstProperTraceSplit_sound state.value state.nonempty
            state.degree power bit found).2
          let children := state.traceChildren power bit proper
          (scanWithDivisionBudget state).2 +
            treeDivisionBudget fuel children.1 +
            treeDivisionBudget fuel children.2

/-- A degree-`D` tree has fewer than `2D` nodes. Every node tests at most
    `128D` candidates, with two charged trace evaluations per candidate. -/
theorem treeDivisionBudget_le_cubic (fuel : Nat) (state : EDFBucket) :
    treeDivisionBudget fuel state ≤
      (2 * (1 + 129 * (denote state.value).natDegree) *
        (128 * (denote state.value).natDegree)) *
          (2 * (denote state.value).natDegree - 1) := by
  induction fuel generalizing state with
  | zero => simp [treeDivisionBudget]
  | succ fuel inductionHypothesis =>
      unfold treeDivisionBudget
      split
      · have scanCount := scanWithCount_work state
        have scanBudget := scanWithDivisionBudget_bound state
        have root : (scanWithDivisionBudget state).2 ≤
            2 * (1 + 129 * (denote state.value).natDegree) *
              (128 * (denote state.value).natDegree) :=
          scanBudget.trans (Nat.mul_le_mul_left _ scanCount)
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
        have leftCap :
            2 * (1 + 129 * a) * (128 * a) ≤
              2 * (1 + 129 * D) * (128 * D) := by
          exact Nat.mul_le_mul (by omega) (by omega)
        have rightCap :
            2 * (1 + 129 * b) * (128 * b) ≤
              2 * (1 + 129 * D) * (128 * D) := by
          exact Nat.mul_le_mul (by omega) (by omega)
        have leftWork := inductionHypothesis children.1
        have rightWork := inductionHypothesis children.2
        have leftBound : treeDivisionBudget fuel children.1 ≤
            (2 * (1 + 129 * D) * (128 * D)) * (2 * a - 1) :=
          leftWork.trans (Nat.mul_le_mul_right _ leftCap)
        have rightBound : treeDivisionBudget fuel children.2 ≤
            (2 * (1 + 129 * D) * (128 * D)) * (2 * b - 1) :=
          rightWork.trans (Nat.mul_le_mul_right _ rightCap)
        have scanCount := scanWithCount_work state
        have scanBudget := scanWithDivisionBudget_bound state
        have root : (scanWithDivisionBudget state).2 ≤
            2 * (1 + 129 * D) * (128 * D) :=
          scanBudget.trans (Nat.mul_le_mul_left _ scanCount)
        have nodeCount : 1 + (2 * a - 1) + (2 * b - 1) =
            2 * D - 1 := by omega
        change (scanWithDivisionBudget state).2 +
            treeDivisionBudget fuel children.1 +
              treeDivisionBudget fuel children.2 ≤
          (2 * (1 + 129 * D) * (128 * D)) * (2 * D - 1)
        calc
          _ ≤ (2 * (1 + 129 * D) * (128 * D)) +
              (2 * (1 + 129 * D) * (128 * D)) * (2 * a - 1) +
                (2 * (1 + 129 * D) * (128 * D)) * (2 * b - 1) :=
            Nat.add_le_add (Nat.add_le_add root leftBound) rightBound
          _ = (2 * (1 + 129 * D) * (128 * D)) *
              (1 + (2 * a - 1) + (2 * b - 1)) := by
            simp [Nat.mul_add, Nat.add_assoc]
          _ = _ := by rw [nodeCount]

end Cryptopals.PolynomialEDFTreeDivisionWork63
