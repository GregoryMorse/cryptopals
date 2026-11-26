import PolynomialDdfSourceXorBudget63
import PolynomialDdfSourceCallBudget63
import PolynomialDdfSchoolbookBudget63
import PolynomialDdfAddXorBudget63

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Linked-list controller overhead for the cached DDF source: the running
length test, comparisons of the bucket with `[1]`, and an emitted entry cons.
This is a source-shaped list-cell charge, not a machine-runtime claim. -/
namespace Cryptopals.PolynomialDdfControlCellBudget63

open GF128WordPolynomial
open SquareFreeSource63 PolynomialDdfDegreeBudget63
open DdfCachedState63 DdfCachedLoop63 DdfCachedSquareWork63
open PolynomialDdfSquareCellBudget63 PolynomialDdfGcdCellBudget63
open PolynomialDdfDivisionCellBudget63 PolynomialDdfSourceCallBudget63
open PolynomialDdfSchoolbookBudget63 PolynomialDdfAddXorBudget63

abbrev Word := GF128Bit.Word

def lengthWithCells : List Word → Nat × Nat
  | [] => (0, 1)
  | _ :: tail =>
      let later := lengthWithCells tail
      (later.1 + 1, later.2 + 1)

theorem length_with_cells_result (value : List Word) :
    (lengthWithCells value).1 = value.length := by
  induction value with
  | nil => rfl
  | cons _ tail ih => simp [lengthWithCells, ih]

theorem length_with_cells_cost (value : List Word) :
    (lengthWithCells value).2 = value.length + 1 := by
  induction value with
  | nil => rfl
  | cons _ tail ih => simp [lengthWithCells, ih, Nat.add_assoc]

def unitGuardWithCells : List Word → Bool × Nat
  | [] => (false, 1)
  | [x] => (decide (x = 1), 2)
  | _ :: _ :: _ => (false, 2)

theorem unit_guard_with_cells_result (value : List Word) :
    (unitGuardWithCells value).1 = decide (value = [1]) := by
  cases value with
  | nil => rfl
  | cons x tail =>
      cases tail with
      | nil => simp [unitGuardWithCells]
      | cons y rest => simp [unitGuardWithCells]

theorem unit_guard_with_cells_le (value : List Word) :
    (unitGuardWithCells value).2 ≤ 2 := by
  cases value with
  | nil => simp [unitGuardWithCells]
  | cons _ tail =>
      cases tail with
      | nil => simp [unitGuardWithCells]
      | cons _ _ => simp [unitGuardWithCells]

def runningWithCells (state : State) : Bool × Nat :=
  let length := lengthWithCells state.algebra.current
  (decide (2 * state.algebra.degree ≤ length.1 - 1), length.2)

theorem running_with_cells_result (state : State) :
    (runningWithCells state).1 = decide (Running state) := by
  simp [runningWithCells, length_with_cells_result, Running]
  rfl

theorem running_with_cells_cost (state : State) :
    (runningWithCells state).2 = state.algebra.current.length + 1 := by
  simp only [runningWithCells, length_with_cells_cost]

def unitGuardCells (state : State) : Nat :=
  (unitGuardWithCells (layer state)).2

theorem unit_guard_cells_le (state : State) : unitGuardCells state ≤ 2 :=
  unit_guard_with_cells_le (layer state)

def sourceNextCurrentControlCells (state : State) : Nat :=
  unitGuardCells state

def sourceNextCachedControlCells (state : State) : Nat :=
  unitGuardCells state +
    if layer state = [1] then 0 else sourceNextCurrentControlCells state

def sourceLoopHeadControlCells (state : State) : Nat :=
  unitGuardCells state +
    if layer state = [1] then 0 else 1

def sourceRoundControlCells (state : State) : Nat :=
  sourceNextCurrentControlCells state +
    sourceNextCachedControlCells state + sourceLoopHeadControlCells state

theorem source_round_control_cells_unit (state : State)
    (unit : layer state = [1]) :
    sourceRoundControlCells state = 3 * unitGuardCells state := by
  simp only [sourceRoundControlCells, sourceNextCurrentControlCells,
    sourceNextCachedControlCells, sourceLoopHeadControlCells, unit, ite_true]
  omega

theorem source_round_control_cells_nonunit (state : State)
    (nonunit : layer state ≠ [1]) :
    sourceRoundControlCells state = 4 * unitGuardCells state + 1 := by
  simp only [sourceRoundControlCells, sourceNextCurrentControlCells,
    sourceNextCachedControlCells, sourceLoopHeadControlCells, nonunit, ite_false]
  omega

theorem source_round_control_cells_le (state : State) :
    sourceRoundControlCells state ≤ 9 := by
  have guard := unit_guard_cells_le state
  by_cases unit : layer state = [1]
  · rw [source_round_control_cells_unit state unit]
    omega
  · rw [source_round_control_cells_nonunit state unit]
    omega

def sourceLoopControlCells (state : State) : Nat := by
  if active : Running state then
    exact (runningWithCells state).2 + sourceRoundControlCells state +
      sourceLoopControlCells (step state)
  else exact (runningWithCells state).2
  termination_by measure state
  decreasing_by
    all_goals
      apply measure_decreases
      assumption

theorem source_loop_control_cells_le (state : State) (width : Nat)
    (currentBound : state.algebra.current.length ≤ width) :
    sourceLoopControlCells state ≤
      (loop state).rounds * (width + 10) + (width + 1) := by
  rw [sourceLoopControlCells, loop]
  split
  · rename_i active
    have nextBound := (step_current_length_le state).trans currentBound
    have later := source_loop_control_cells_le (step state) width nextBound
    have round := source_round_control_cells_le state
    have check : (runningWithCells state).2 ≤ width + 1 := by
      rw [running_with_cells_cost]
      omega
    change (runningWithCells state).2 + sourceRoundControlCells state +
      sourceLoopControlCells (step state) ≤
        ((loop (step state)).rounds + 1) * (width + 10) + (width + 1)
    rw [Nat.add_mul]
    omega
  · rw [running_with_cells_cost]
    omega
  termination_by measure state
  decreasing_by
    all_goals
      apply measure_decreases
      assumption

def controlCellSum : (entries : List Layer) →
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) → Nat
  | [], _ => 0
  | entry :: rest, good =>
      sourceLoopControlCells (stateFor entry (good entry List.mem_cons_self)) +
        controlCellSum rest
          (fun later member => good later (List.mem_cons_of_mem _ member))

theorem control_cell_sum_le (entries : List Layer) :
    ∀ (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry)
      (width : Nat),
      SquareFreeDegreeBudget63.weight entries + 1 ≤ width →
      controlCellSum entries good ≤
        roundSum entries good * (width + 10) + entries.length * (width + 1) := by
  induction entries with
  | nil =>
      intro good width bound
      simp [controlCellSum, roundSum]
  | cons entry rest ih =>
      intro good width weightBound
      let first := good entry List.mem_cons_self
      let laterGood : ∀ e ∈ rest, SquareFreeSource63.Good e :=
        fun e member => good e (List.mem_cons_of_mem _ member)
      have restBound : SquareFreeDegreeBudget63.weight rest + 1 ≤ width := by
        have smaller : SquareFreeDegreeBudget63.weight rest ≤
            SquareFreeDegreeBudget63.weight (entry :: rest) := by
          simp only [SquareFreeDegreeBudget63.weight]
          omega
        omega
      have firstWidth : entry.1.length ≤ width :=
        (layer_length_le_weight_add_one entry rest first).trans weightBound
      have currentWidth : (stateFor entry first).algebra.current.length ≤ width := by
        change entry.1.length ≤ width
        exact firstWidth
      have current := source_loop_control_cells_le
        (stateFor entry first) width currentWidth
      have later := ih laterGood width restBound
      simp only [controlCellSum, roundSum, List.length_cons]
      rw [Nat.add_mul, Nat.succ_mul]
      omega

def totalControlCells (input : SquareFreeSource63.Input) : Nat :=
  controlCellSum (SquareFreeSource63.run input).entries
    (SquareFreeSource63.run_good input)

theorem total_control_cells_le_degree (input : SquareFreeSource63.Input) :
    totalControlCells input ≤ (denote input.value).natDegree *
      (2 * (denote input.value).natDegree + 13) := by
  have work := control_cell_sum_le
    (SquareFreeSource63.run input).entries
    (SquareFreeSource63.run_good input)
    ((denote input.value).natDegree + 1)
    (by rw [SquareFreeDegreeBudget63.run_weight])
  have rounds := total_rounds_le_degree input
  have layers := SquareFreeDegreeBudget63.run_layer_bound input
  have first := Nat.mul_le_mul_right
    ((denote input.value).natDegree + 1 + 10) rounds
  have second := Nat.mul_le_mul_right
    ((denote input.value).natDegree + 1 + 1) layers
  unfold totalControlCells
  calc
    _ ≤ roundSum (SquareFreeSource63.run input).entries
          (SquareFreeSource63.run_good input) *
          ((denote input.value).natDegree + 1 + 10) +
        (SquareFreeSource63.run input).entries.length *
          ((denote input.value).natDegree + 1 + 1) := work
    _ ≤ (denote input.value).natDegree *
          ((denote input.value).natDegree + 1 + 10) +
        (denote input.value).natDegree *
          ((denote input.value).natDegree + 1 + 1) := by
      exact Nat.add_le_add (by simpa only [totalRounds] using first) second
    _ = _ := by ring

def totalListedCellVisits (input : SquareFreeSource63.Input) : Nat :=
  totalSourceCells input + totalSchoolbookCells input +
    totalBucketAddCells input + totalControlCells input

theorem total_listed_cell_visits_le_degree
    (input : SquareFreeSource63.Input) :
    totalListedCellVisits input ≤ (denote input.value).natDegree *
      (8 * (128 * squareCellCap ((denote input.value).natDegree + 1)) +
        7 * gcdCellCap ((denote input.value).natDegree + 3) +
        5 * divisionCellCap ((denote input.value).natDegree + 3) +
        8 * (128 * schoolbookCellCap ((denote input.value).natDegree + 1)) +
        28 + (2 * (denote input.value).natDegree + 13)) := by
  have source := total_source_cells_le_degree input
  have schoolbook := total_schoolbook_cells_le_degree input
  have bucket := total_bucket_add_cells_le_degree input
  have control := total_control_cells_le_degree input
  unfold totalListedCellVisits
  calc
    _ ≤ (denote input.value).natDegree *
          (8 * (128 * squareCellCap ((denote input.value).natDegree + 1)) +
            7 * gcdCellCap ((denote input.value).natDegree + 3) +
            5 * divisionCellCap ((denote input.value).natDegree + 3)) +
        (denote input.value).natDegree *
          (8 * (128 * schoolbookCellCap ((denote input.value).natDegree + 1))) +
        (denote input.value).natDegree * (7 * 4) +
        (denote input.value).natDegree *
          (2 * (denote input.value).natDegree + 13) :=
      Nat.add_le_add (Nat.add_le_add (Nat.add_le_add source schoolbook) bucket)
        control
    _ = _ := by ring

end Cryptopals.PolynomialDdfControlCellBudget63
