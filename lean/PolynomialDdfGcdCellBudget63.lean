import PolynomialDdfSquareCellBudget63
import GF128WordMonicGCDWork63

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Coefficient-list work in the cached DDF bucket GCD. The counted
Euclidean/monic operation is identified with the source bucket, then charged
once per active controller round across all computed square-free layers. -/
namespace Cryptopals.PolynomialDdfGcdCellBudget63

open GF128WordPolynomial GF128WordDivision
open SquareFreeSource63 PolynomialDdfDegreeBudget63
open DdfCachedState63 DdfCachedLoop63 DdfCachedSquareWork63
open PolynomialDdfSquareCellBudget63 GF128WordMonicGCDWork63

abbrev Word := GF128Bit.Word

def bucketGcdWork (state : State) : GF128WordMonicWork63.MonicWork :=
  monicGcdWithWork state.algebra.current
    (addWords (DdfCachedArithmetic63.advance state.algebra.current
      state.algebra.currentNonempty state.cached) [0, 1])

theorem bucket_gcd_work_result (state : State) :
    (bucketGcdWork state).result = layer state := by
  exact monic_gcd_with_work_result _ _

theorem add_x_length_le (value : List Word) :
    (addWords value [0, 1]).length ≤ value.length + 2 := by
  cases value with
  | nil => simp [addWords]
  | cons x rest =>
      cases rest with
      | nil => simp [addWords]
      | cons y tail =>
          cases tail <;> simp [addWords]

def gcdCellCap (width : Nat) : Nat :=
  width * (width * (width * width + 2 * width + 1)) + 4 * width

theorem bucket_gcd_cells_le (state : State) (width : Nat)
    (currentBound : state.algebra.current.length ≤ width) :
    (bucketGcdWork state).cells ≤ gcdCellCap (width + 2) := by
  have advanced := advance_length_lt state.algebra.current state.cached
    state.algebra.currentNonempty
  have rightLength := add_x_length_le
    (DdfCachedArithmetic63.advance state.algebra.current
      state.algebra.currentNonempty state.cached)
  have rightBound :
      (addWords (DdfCachedArithmetic63.advance state.algebra.current
        state.algebra.currentNonempty state.cached) [0, 1]).length ≤ width + 2 := by
    omega
  have leftBound : state.algebra.current.length ≤ width + 2 := by omega
  exact monic_gcd_cells_le _ _ (width + 2) leftBound rightBound

def loopGcdCells (state : State) : Nat := by
  if active : Running state then
    exact (bucketGcdWork state).cells + loopGcdCells (step state)
  else exact 0
  termination_by measure state
  decreasing_by
    all_goals
      apply measure_decreases
      assumption

theorem loop_gcd_cells_le (state : State) (width : Nat)
    (currentBound : state.algebra.current.length ≤ width) :
    loopGcdCells state ≤ (loop state).rounds * gcdCellCap (width + 2) := by
  rw [loopGcdCells, loop]
  split
  · rename_i active
    have nextBound := (step_current_length_le state).trans currentBound
    have later := loop_gcd_cells_le (step state) width nextBound
    have current := bucket_gcd_cells_le state width currentBound
    change (bucketGcdWork state).cells + loopGcdCells (step state) ≤
      ((loop (step state)).rounds + 1) * gcdCellCap (width + 2)
    rw [Nat.add_mul]
    omega
  · exact Nat.zero_le _
  termination_by measure state
  decreasing_by
    all_goals
      apply measure_decreases
      assumption

def gcdCellSum : (entries : List Layer) →
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) → Nat
  | [], _ => 0
  | entry :: rest, good =>
      loopGcdCells (stateFor entry (good entry List.mem_cons_self)) +
        gcdCellSum rest (fun later member => good later (List.mem_cons_of_mem _ member))

theorem gcd_cell_sum_le_round_sum (entries : List Layer) :
    ∀ (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry)
      (width : Nat),
      SquareFreeDegreeBudget63.weight entries + 1 ≤ width →
      gcdCellSum entries good ≤ roundSum entries good * gcdCellCap (width + 2) := by
  induction entries with
  | nil =>
      intro good width bound
      simp [gcdCellSum, roundSum]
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
      have current := loop_gcd_cells_le (stateFor entry first) width currentWidth
      have later := ih laterGood width restBound
      simp only [gcdCellSum, roundSum]
      rw [Nat.add_mul]
      omega

def totalGcdCells (input : SquareFreeSource63.Input) : Nat :=
  gcdCellSum (SquareFreeSource63.run input).entries
    (SquareFreeSource63.run_good input)

theorem total_gcd_cells_le_degree (input : SquareFreeSource63.Input) :
    totalGcdCells input ≤ (denote input.value).natDegree *
      gcdCellCap ((denote input.value).natDegree + 3) := by
  have work := gcd_cell_sum_le_round_sum
    (SquareFreeSource63.run input).entries
    (SquareFreeSource63.run_good input)
    ((denote input.value).natDegree + 1)
    (by rw [SquareFreeDegreeBudget63.run_weight])
  have rounds := total_rounds_le_degree input
  have scaled := Nat.mul_le_mul_right
    (gcdCellCap ((denote input.value).natDegree + 1 + 2)) rounds
  simpa only [totalGcdCells, totalRounds, Nat.add_assoc, Nat.reduceAdd] using
    work.trans scaled

end Cryptopals.PolynomialDdfGcdCellBudget63
