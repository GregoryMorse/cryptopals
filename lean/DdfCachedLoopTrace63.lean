import PolynomialDdfSourceCallBudget63
import PolynomialDdfControlCellBudget63

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 10000

/-! Execute the cached DDF loop's own branch tree while recording the
source-shaped repeated-call cell charge. Primitive arithmetic costs remain
delegated to their existing counted implementations. -/
namespace Cryptopals.DdfCachedLoopTrace63

open DdfCachedState63 DdfCachedLoop63 DdfCachedSquareWork63 PolynomialDdfSourceCallBudget63 PolynomialDdfSquareCellBudget63 PolynomialDdfGcdCellBudget63 PolynomialDdfDivisionCellBudget63 PolynomialDdfControlCellBudget63 SquareFreeSource63 PolynomialDdfDegreeBudget63

def loopWithSourceCells (state : State) : Report × Nat := by
  if active : Running state then
    let tail := loopWithSourceCells (step state)
    exact (⟨if layer state = [1] then tail.1.entries
             else (layer state, state.algebra.degree) :: tail.1.entries,
           tail.1.finalState, tail.1.rounds + 1⟩,
          sourceRoundCells state + tail.2)
  else exact (⟨[], state, 0⟩, 0)
  termination_by measure state
  decreasing_by
    all_goals
      apply measure_decreases
      assumption

theorem loop_with_source_cells_result (state : State) :
    (loopWithSourceCells state).1 = loop state := by
  rw [loopWithSourceCells, loop]
  split
  · rename_i active
    dsimp only
    rw [loop_with_source_cells_result (step state)]
  · rfl
  termination_by measure state
  decreasing_by
    all_goals
      apply measure_decreases
      assumption

theorem loop_with_source_cells_charge (state : State) :
    (loopWithSourceCells state).2 = sourceLoopCells state := by
  rw [loopWithSourceCells, sourceLoopCells]
  split
  · rename_i active
    dsimp only
    rw [loop_with_source_cells_charge (step state)]
  · rfl
  termination_by measure state
  decreasing_by
    all_goals
      apply measure_decreases
      assumption

theorem loop_with_source_cells_le (state : State) :
    (loopWithSourceCells state).2 ≤
      8 * loopSquareCells state + 7 * loopGcdCells state +
        2 * loopDivisionCells state := by
  rw [loop_with_source_cells_charge]
  exact source_loop_cells_le state

def loopWithJointCells (state : State) : Report × Nat := by
  if active : Running state then
    let tail := loopWithJointCells (step state)
    exact (⟨if layer state = [1] then tail.1.entries
             else (layer state, state.algebra.degree) :: tail.1.entries,
           tail.1.finalState, tail.1.rounds + 1⟩,
          (runningWithCells state).2 + sourceRoundCells state +
            sourceRoundControlCells state + tail.2)
  else exact (⟨[], state, 0⟩, (runningWithCells state).2)
  termination_by measure state
  decreasing_by
    all_goals
      apply measure_decreases
      assumption

theorem loop_with_joint_cells_result (state : State) :
    (loopWithJointCells state).1 = loop state := by
  rw [loopWithJointCells, loop]
  split
  · rename_i active
    dsimp only
    rw [loop_with_joint_cells_result (step state)]
  · rfl
  termination_by measure state
  decreasing_by
    all_goals
      apply measure_decreases
      assumption

theorem loop_with_joint_cells_charge (state : State) :
    (loopWithJointCells state).2 =
      sourceLoopCells state + sourceLoopControlCells state := by
  rw [loopWithJointCells, sourceLoopCells, sourceLoopControlCells]
  split
  · rename_i active
    dsimp only
    rw [loop_with_joint_cells_charge (step state)]
    omega
  · simp
  termination_by measure state
  decreasing_by
    all_goals
      apply measure_decreases
      assumption

theorem loop_with_joint_cells_le (state : State) (width : Nat)
    (currentBound : state.algebra.current.length ≤ width) :
    (loopWithJointCells state).2 ≤
      (8 * loopSquareCells state + 7 * loopGcdCells state +
        2 * loopDivisionCells state) +
      ((loop state).rounds * (width + 10) + (width + 1)) := by
  rw [loop_with_joint_cells_charge]
  exact Nat.add_le_add (source_loop_cells_le state)
    (source_loop_control_cells_le state width currentBound)

abbrev Layer := SquareFreeSource63.Entry

def jointCellSum :
    (entries : List Layer) →
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) → Nat
  | [], _ => 0
  | entry :: rest, good =>
      (loopWithJointCells (stateFor entry
        (good entry List.mem_cons_self))).2 +
      jointCellSum rest (fun later member =>
        good later (List.mem_cons_of_mem entry member))

theorem joint_cell_sum_eq (entries : List Layer)
    (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry) :
    jointCellSum entries good =
      sourceCellSum entries good + controlCellSum entries good := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
    simp only [jointCellSum, sourceCellSum, controlCellSum]
    rw [loop_with_joint_cells_charge, ih]
    omega

def totalJointCells (input : SquareFreeSource63.Input) : Nat :=
  jointCellSum (SquareFreeSource63.run input).entries
    (SquareFreeSource63.run_good input)

theorem total_joint_cells_eq (input : SquareFreeSource63.Input) :
    totalInitialDivisionCells input + totalJointCells input =
      totalSourceCells input + totalControlCells input := by
  unfold totalJointCells totalSourceCells totalControlCells
  rw [joint_cell_sum_eq]
  omega

end Cryptopals.DdfCachedLoopTrace63