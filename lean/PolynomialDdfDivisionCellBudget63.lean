import PolynomialDdfGcdCellBudget63
import GF128WordDivisionCellWork63

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Count the two manual polynomial divisions in a cached DDF step:
the nonunit bucket quotient and the reduction of the advanced cache modulo
the new current polynomial. A unit bucket executes neither division. -/
namespace Cryptopals.PolynomialDdfDivisionCellBudget63

open GF128WordPolynomial GF128WordDivision GF128WordGCD
open GF128WordTraceLength63 GF128WordDivisionCellWork63
open GF128WordGCDCellWork63 GF128WordMonicGCDWork63
open SquareFreeSource63 PolynomialDdfDegreeBudget63
open DdfCachedState63 DdfCachedLoop63 DdfCachedSquareWork63
open PolynomialDdfSquareCellBudget63 PolynomialDdfGcdCellBudget63

abbrev Word := GF128Bit.Word

theorem monic_words_length_le (value : List Word) :
    (monicWords value).length ≤ value.length := by
  by_cases empty : trimWords value = []
  · simp [monicWords, empty]
  · have normalized := trimWords_length_le value
    have scaled := GF128WordMonicWork63.scale_words_length
      (GF128Power.inverseWord ((trimWords value).getLast empty))
      (trimWords value)
    have result := trimWords_length_le
      (scaleWords (GF128Power.inverseWord ((trimWords value).getLast empty))
        (trimWords value))
    simp only [monicWords, empty, dite_false]
    omega

theorem monic_gcd_words_length_le (left right : List Word) :
    (monicGcdWords left right).length ≤ max left.length right.length := by
  have short := monic_words_length_le (gcdWords left right)
  have gcdBound := gcd_words_result_length_le left right
  rw [gcd_words_with_cells_result] at gcdBound
  simpa only [monicGcdWords] using short.trans gcdBound

theorem layer_length_le (state : State) (width : Nat)
    (currentBound : state.algebra.current.length ≤ width) :
    (layer state).length ≤ width + 2 := by
  have advanced := advance_length_lt state.algebra.current state.cached
    state.algebra.currentNonempty
  have summed := add_x_length_le
    (DdfCachedArithmetic63.advance state.algebra.current
      state.algebra.currentNonempty state.cached)
  have gcdBound := monic_gcd_words_length_le state.algebra.current
    (addWords (DdfCachedArithmetic63.advance state.algebra.current
      state.algebra.currentNonempty state.cached) [0, 1])
  change (layer state).length ≤
    max state.algebra.current.length
      (addWords (DdfCachedArithmetic63.advance state.algebra.current
        state.algebra.currentNonempty state.cached) [0, 1]).length at gcdBound
  omega

def divisionCells (dividend divisor : List Word)
    (nonempty : trimWords divisor ≠ []) : Nat :=
  loopCellVisits (trimWords dividend).length (trimWords divisor)
    nonempty (trimWords dividend)
    (List.replicate (quotientSize (trimWords dividend) (trimWords divisor)) 0)

def divisionCellCap (width : Nat) : Nat :=
  width * (width * width + 2 * width + 1)

theorem division_cells_le_cap (dividend divisor : List Word)
    (nonempty : trimWords divisor ≠ []) (width : Nat)
    (dividendBound : dividend.length ≤ width)
    (divisorBound : divisor.length ≤ width) :
    divisionCells dividend divisor nonempty ≤ divisionCellCap width := by
  have source := divide_words_cell_visits_input_le dividend divisor nonempty
  apply source.trans
  simp only [divisionCellCap]
  gcongr

def currentDivisionCells (state : State) : Nat :=
  if layer state = [1] then 0
  else divisionCells state.algebra.current (layer state) (layer_nonempty state)

def cacheDivisionCells (state : State) : Nat :=
  if layer state = [1] then 0
  else divisionCells
    (DdfCachedArithmetic63.advance state.algebra.current
      state.algebra.currentNonempty state.cached)
    (nextCurrent state) (nextCurrent_nonempty state)

theorem current_division_cells_le (state : State) (width : Nat)
    (currentBound : state.algebra.current.length ≤ width) :
    currentDivisionCells state ≤ divisionCellCap (width + 2) := by
  unfold currentDivisionCells
  split_ifs with unit
  · exact Nat.zero_le _
  · have divisorBound := layer_length_le state width currentBound
    have dividendBound : state.algebra.current.length ≤ width + 2 := by omega
    exact division_cells_le_cap _ _ _ (width + 2)
      dividendBound divisorBound

theorem cache_division_cells_le (state : State) (width : Nat)
    (currentBound : state.algebra.current.length ≤ width) :
    cacheDivisionCells state ≤ divisionCellCap (width + 2) := by
  unfold cacheDivisionCells
  split_ifs with unit
  · exact Nat.zero_le _
  · have advanced := advance_length_lt state.algebra.current state.cached
      state.algebra.currentNonempty
    have newCurrent := step_current_length_le state
    have divisorBound : (nextCurrent state).length ≤ width + 2 := by
      change (nextCurrent state).length ≤ state.algebra.current.length at newCurrent
      omega
    have dividendBound :
        (DdfCachedArithmetic63.advance state.algebra.current
          state.algebra.currentNonempty state.cached).length ≤ width + 2 := by
      omega
    exact division_cells_le_cap _ _ _ (width + 2)
      dividendBound divisorBound

def roundDivisionCells (state : State) : Nat :=
  currentDivisionCells state + cacheDivisionCells state

theorem round_division_cells_le (state : State) (width : Nat)
    (currentBound : state.algebra.current.length ≤ width) :
    roundDivisionCells state ≤ 2 * divisionCellCap (width + 2) := by
  have first := current_division_cells_le state width currentBound
  have second := cache_division_cells_le state width currentBound
  unfold roundDivisionCells
  omega

def loopDivisionCells (state : State) : Nat := by
  if active : Running state then
    exact roundDivisionCells state + loopDivisionCells (step state)
  else exact 0
  termination_by measure state
  decreasing_by
    all_goals
      apply measure_decreases
      assumption

theorem loop_division_cells_le (state : State) (width : Nat)
    (currentBound : state.algebra.current.length ≤ width) :
    loopDivisionCells state ≤ (loop state).rounds *
      (2 * divisionCellCap (width + 2)) := by
  rw [loopDivisionCells, loop]
  split
  · rename_i active
    have nextBound := (step_current_length_le state).trans currentBound
    have later := loop_division_cells_le (step state) width nextBound
    have current := round_division_cells_le state width currentBound
    change roundDivisionCells state + loopDivisionCells (step state) ≤
      ((loop (step state)).rounds + 1) * (2 * divisionCellCap (width + 2))
    rw [Nat.add_mul]
    omega
  · exact Nat.zero_le _
  termination_by measure state
  decreasing_by
    all_goals
      apply measure_decreases
      assumption

def divisionCellSum : (entries : List Layer) →
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) → Nat
  | [], _ => 0
  | entry :: rest, good =>
      loopDivisionCells (stateFor entry (good entry List.mem_cons_self)) +
        divisionCellSum rest (fun later member => good later (List.mem_cons_of_mem _ member))

theorem division_cell_sum_le_round_sum (entries : List Layer) :
    ∀ (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry)
      (width : Nat),
      SquareFreeDegreeBudget63.weight entries + 1 ≤ width →
      divisionCellSum entries good ≤ roundSum entries good *
        (2 * divisionCellCap (width + 2)) := by
  induction entries with
  | nil =>
      intro good width bound
      simp [divisionCellSum, roundSum]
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
      have current := loop_division_cells_le (stateFor entry first) width currentWidth
      have later := ih laterGood width restBound
      simp only [divisionCellSum, roundSum]
      rw [Nat.add_mul]
      omega

def totalDivisionCells (input : SquareFreeSource63.Input) : Nat :=
  divisionCellSum (SquareFreeSource63.run input).entries
    (SquareFreeSource63.run_good input)

theorem total_division_cells_le_degree (input : SquareFreeSource63.Input) :
    totalDivisionCells input ≤ (denote input.value).natDegree *
      (2 * divisionCellCap ((denote input.value).natDegree + 3)) := by
  have work := division_cell_sum_le_round_sum
    (SquareFreeSource63.run input).entries
    (SquareFreeSource63.run_good input)
    ((denote input.value).natDegree + 1)
    (by rw [SquareFreeDegreeBudget63.run_weight])
  have rounds := total_rounds_le_degree input
  have scaled := Nat.mul_le_mul_right
    (2 * divisionCellCap ((denote input.value).natDegree + 1 + 2)) rounds
  simpa only [totalDivisionCells, totalRounds, Nat.add_assoc, Nat.reduceAdd] using
    work.trans scaled

def initialDivisionCells (entry : Layer)
    (good : SquareFreeSource63.Good entry) : Nat :=
  divisionCells [0, 1] entry.1
    (trimWords_nonempty_of_denote_nonzero _ good.1.ne_zero)

theorem initial_division_cells_le (entry : Layer)
    (good : SquareFreeSource63.Good entry) (width : Nat)
    (entryBound : entry.1.length ≤ width) :
    initialDivisionCells entry good ≤ divisionCellCap (width + 2) := by
  have dividendBound : ([0, 1] : List Word).length ≤ width + 2 := by simp
  have divisorBound : entry.1.length ≤ width + 2 := by omega
  exact division_cells_le_cap _ _ _ (width + 2)
    dividendBound divisorBound

def initialCellSum : (entries : List Layer) →
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) → Nat
  | [], _ => 0
  | entry :: rest, good =>
      initialDivisionCells entry (good entry List.mem_cons_self) +
        initialCellSum rest (fun later member => good later (List.mem_cons_of_mem _ member))

theorem initial_cell_sum_le_length (entries : List Layer) :
    ∀ (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry)
      (width : Nat),
      SquareFreeDegreeBudget63.weight entries + 1 ≤ width →
      initialCellSum entries good ≤ entries.length * divisionCellCap (width + 2) := by
  induction entries with
  | nil =>
      intro good width bound
      simp [initialCellSum]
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
      have current := initial_division_cells_le entry first width firstWidth
      have later := ih laterGood width restBound
      simp only [initialCellSum, List.length_cons, Nat.succ_mul]
      omega

def totalInitialDivisionCells (input : SquareFreeSource63.Input) : Nat :=
  initialCellSum (SquareFreeSource63.run input).entries
    (SquareFreeSource63.run_good input)

theorem total_initial_division_cells_le_degree
    (input : SquareFreeSource63.Input) :
    totalInitialDivisionCells input ≤ (denote input.value).natDegree *
      divisionCellCap ((denote input.value).natDegree + 3) := by
  have work := initial_cell_sum_le_length
    (SquareFreeSource63.run input).entries
    (SquareFreeSource63.run_good input)
    ((denote input.value).natDegree + 1)
    (by rw [SquareFreeDegreeBudget63.run_weight])
  have count := SquareFreeDegreeBudget63.run_layer_bound input
  have scaled := Nat.mul_le_mul_right
    (divisionCellCap ((denote input.value).natDegree + 1 + 2)) count
  simpa only [totalInitialDivisionCells, Nat.add_assoc, Nat.reduceAdd] using
    work.trans scaled

def totalAllDivisionCells (input : SquareFreeSource63.Input) : Nat :=
  totalInitialDivisionCells input + totalDivisionCells input

theorem total_all_division_cells_le_degree
    (input : SquareFreeSource63.Input) :
    totalAllDivisionCells input ≤ (denote input.value).natDegree *
      (3 * divisionCellCap ((denote input.value).natDegree + 3)) := by
  have initial := total_initial_division_cells_le_degree input
  have rounds := total_division_cells_le_degree input
  unfold totalAllDivisionCells
  calc
    _ ≤ (denote input.value).natDegree *
        divisionCellCap ((denote input.value).natDegree + 3) +
        (denote input.value).natDegree *
          (2 * divisionCellCap ((denote input.value).natDegree + 3)) :=
      Nat.add_le_add initial rounds
    _ = _ := by ring

def totalCoveredDdfCells (input : SquareFreeSource63.Input) : Nat :=
  PolynomialDdfSquareCellBudget63.totalSquareCells input +
    PolynomialDdfGcdCellBudget63.totalGcdCells input +
    totalAllDivisionCells input

theorem total_covered_ddf_cells_le_degree
    (input : SquareFreeSource63.Input) :
    totalCoveredDdfCells input ≤ (denote input.value).natDegree *
      (128 * squareCellCap ((denote input.value).natDegree + 1) +
        gcdCellCap ((denote input.value).natDegree + 3) +
        3 * divisionCellCap ((denote input.value).natDegree + 3)) := by
  have squares := PolynomialDdfSquareCellBudget63.total_square_cells_le_degree input
  have gcd := PolynomialDdfGcdCellBudget63.total_gcd_cells_le_degree input
  have divisions := total_all_division_cells_le_degree input
  unfold totalCoveredDdfCells
  calc
    _ ≤ (denote input.value).natDegree *
          (128 * squareCellCap ((denote input.value).natDegree + 1)) +
        (denote input.value).natDegree *
          gcdCellCap ((denote input.value).natDegree + 3) +
        (denote input.value).natDegree *
          (3 * divisionCellCap ((denote input.value).natDegree + 3)) :=
      Nat.add_le_add (Nat.add_le_add squares gcd) divisions
    _ = _ := by ring

end Cryptopals.PolynomialDdfDivisionCellBudget63
