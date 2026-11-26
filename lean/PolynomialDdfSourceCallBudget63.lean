import PolynomialDdfDivisionCellBudget63

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Source-shaped call tree for the executable cached DDF controller.
The cost functions reproduce the computational branches in `nextCurrent`,
`nextCached`, `step`, and `loop`, charging each repeated `layer` occurrence.
Proof fields are erased, and their construction is outside this model. -/
namespace Cryptopals.PolynomialDdfSourceCallBudget63

open GF128WordPolynomial GF128WordDivision
open SquareFreeSource63 PolynomialDdfDegreeBudget63
open DdfCachedState63 DdfCachedLoop63 DdfCachedSquareWork63
open PolynomialDdfSquareCellBudget63 PolynomialDdfGcdCellBudget63
open PolynomialDdfDivisionCellBudget63

def sourceAdvanceCells (state : State) : Nat :=
  squareIterCells state.algebra.current state.algebra.currentNonempty 128 state.cached

def sourceLayerCells (state : State) : Nat :=
  sourceAdvanceCells state + (bucketGcdWork state).cells

/-- The test evaluates `layer`; the nonunit division evaluates it again. -/
def sourceNextCurrentCells (state : State) : Nat :=
  sourceLayerCells state +
    if layer state = [1] then 0
    else sourceLayerCells state + currentDivisionCells state

/-- One standalone advance, a bucket test, and on the nonunit branch a
second `nextCurrent` evaluation followed by the cache remainder division. -/
def sourceNextCachedCells (state : State) : Nat :=
  sourceAdvanceCells state + sourceLayerCells state +
    if layer state = [1] then 0
    else sourceNextCurrentCells state + cacheDivisionCells state

/-- The loop tests the bucket, then evaluates it again to emit a nonunit. -/
def sourceLoopHeadCells (state : State) : Nat :=
  sourceLayerCells state +
    if layer state = [1] then 0 else sourceLayerCells state

def sourceRoundCells (state : State) : Nat :=
  sourceNextCurrentCells state + sourceNextCachedCells state +
    sourceLoopHeadCells state

theorem source_round_cells_unit (state : State)
    (unit : layer state = [1]) :
    sourceRoundCells state =
      4 * sourceAdvanceCells state + 3 * (bucketGcdWork state).cells := by
  simp only [sourceRoundCells, sourceNextCurrentCells, sourceNextCachedCells,
    sourceLoopHeadCells, sourceLayerCells, unit, ite_true]
  omega

theorem source_round_cells_nonunit (state : State)
    (nonunit : layer state ≠ [1]) :
    sourceRoundCells state =
      8 * sourceAdvanceCells state + 7 * (bucketGcdWork state).cells +
        2 * currentDivisionCells state + cacheDivisionCells state := by
  simp only [sourceRoundCells, sourceNextCurrentCells, sourceNextCachedCells,
    sourceLoopHeadCells, sourceLayerCells, nonunit, ite_false]
  omega

theorem source_round_cells_le (state : State) :
    sourceRoundCells state ≤
      8 * sourceAdvanceCells state + 7 * (bucketGcdWork state).cells +
        2 * currentDivisionCells state + cacheDivisionCells state := by
  by_cases unit : layer state = [1]
  · rw [source_round_cells_unit state unit]
    omega
  · rw [source_round_cells_nonunit state unit]

def sourceLoopCells (state : State) : Nat := by
  if active : Running state then
    exact sourceRoundCells state + sourceLoopCells (step state)
  else exact 0
  termination_by measure state
  decreasing_by
    all_goals
      apply measure_decreases
      assumption

theorem source_loop_cells_le (state : State) :
    sourceLoopCells state ≤
      8 * loopSquareCells state + 7 * loopGcdCells state +
        2 * loopDivisionCells state := by
  rw [sourceLoopCells, loopSquareCells, loopGcdCells, loopDivisionCells]
  split
  · rename_i active
    have later := source_loop_cells_le (step state)
    have head := source_round_cells_le state
    simp only [active, roundDivisionCells] at *
    change sourceRoundCells state + sourceLoopCells (step state) ≤
      8 * (sourceAdvanceCells state + loopSquareCells (step state)) +
        7 * ((bucketGcdWork state).cells + loopGcdCells (step state)) +
        2 * (currentDivisionCells state + cacheDivisionCells state +
          loopDivisionCells (step state))
    omega
  · simp
  termination_by measure state
  decreasing_by
    all_goals
      apply measure_decreases
      assumption

def sourceCellSum : (entries : List Layer) →
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) → Nat
  | [], _ => 0
  | entry :: rest, good =>
      sourceLoopCells (stateFor entry (good entry List.mem_cons_self)) +
        sourceCellSum rest (fun later member => good later (List.mem_cons_of_mem _ member))

theorem source_cell_sum_le (entries : List Layer)
    (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry) :
    sourceCellSum entries good ≤
      8 * squareCellSum entries good + 7 * gcdCellSum entries good +
        2 * divisionCellSum entries good := by
  induction entries with
  | nil => simp [sourceCellSum, squareCellSum, gcdCellSum, divisionCellSum]
  | cons entry rest ih =>
      let first := good entry List.mem_cons_self
      let laterGood : ∀ e ∈ rest, SquareFreeSource63.Good e :=
        fun e member => good e (List.mem_cons_of_mem _ member)
      have current := source_loop_cells_le (stateFor entry first)
      have later := ih laterGood
      simp only [sourceCellSum, squareCellSum, gcdCellSum, divisionCellSum]
      omega

def totalSourceCells (input : SquareFreeSource63.Input) : Nat :=
  totalInitialDivisionCells input +
    sourceCellSum (SquareFreeSource63.run input).entries
      (SquareFreeSource63.run_good input)

theorem total_source_cells_le_degree (input : SquareFreeSource63.Input) :
    totalSourceCells input ≤ (denote input.value).natDegree *
      (8 * (128 * squareCellCap ((denote input.value).natDegree + 1)) +
        7 * gcdCellCap ((denote input.value).natDegree + 3) +
        5 * divisionCellCap ((denote input.value).natDegree + 3)) := by
  have source := source_cell_sum_le (SquareFreeSource63.run input).entries
    (SquareFreeSource63.run_good input)
  have squares := total_square_cells_le_degree input
  have gcd := total_gcd_cells_le_degree input
  have rounds := total_division_cells_le_degree input
  have initial := total_initial_division_cells_le_degree input
  have eight := Nat.mul_le_mul_left 8 squares
  have seven := Nat.mul_le_mul_left 7 gcd
  have twice := Nat.mul_le_mul_left 2 rounds
  unfold totalSourceCells totalSquareCells totalGcdCells totalDivisionCells at *
  calc
    _ ≤ totalInitialDivisionCells input +
        (8 * squareCellSum (SquareFreeSource63.run input).entries
          (SquareFreeSource63.run_good input) +
        7 * gcdCellSum (SquareFreeSource63.run input).entries
          (SquareFreeSource63.run_good input) +
        2 * divisionCellSum (SquareFreeSource63.run input).entries
          (SquareFreeSource63.run_good input)) :=
      Nat.add_le_add_left source _
    _ ≤ (denote input.value).natDegree *
          divisionCellCap ((denote input.value).natDegree + 3) +
        (8 * ((denote input.value).natDegree *
          (128 * squareCellCap ((denote input.value).natDegree + 1))) +
        7 * ((denote input.value).natDegree *
          gcdCellCap ((denote input.value).natDegree + 3)) +
        2 * ((denote input.value).natDegree *
          (2 * divisionCellCap ((denote input.value).natDegree + 3)))) := by
      omega
    _ = _ := by ring

end Cryptopals.PolynomialDdfSourceCallBudget63
