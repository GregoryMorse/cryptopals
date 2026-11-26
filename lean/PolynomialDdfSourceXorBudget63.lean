import PolynomialDdfGcdXorBudget63
import PolynomialDdfSourceCallBudget63

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Source-shaped XOR-call budget for cached DDF. The controller evaluates
the bucket repeatedly: three times on the unit branch and seven times on the
nonunit branch. The latter also repeats the current quotient division twice
and performs one cache division. -/
namespace Cryptopals.PolynomialDdfSourceXorBudget63

open GF128WordPolynomial
open SquareFreeSource63 PolynomialDdfDegreeBudget63
open DdfCachedState63 DdfCachedLoop63 DdfCachedSquareWork63
open PolynomialDdfSquareCellBudget63 PolynomialDdfGcdCellBudget63
open PolynomialDdfSquareDivisionXorBudget63
open PolynomialDdfDirectDivisionXorBudget63
open PolynomialDdfGcdXorBudget63

def directCap (width : Nat) : Nat :=
  PolynomialDdfDirectDivisionXorBudget63.divisionXorCap width

def sourceLayerNonSquareXors (state : State) : Nat :=
  bucketGcdXors state

def sourceNextCurrentNonSquareXors (state : State) : Nat :=
  sourceLayerNonSquareXors state +
    if layer state = [1] then 0
    else sourceLayerNonSquareXors state + currentDivisionXors state

def sourceNextCachedNonSquareXors (state : State) : Nat :=
  sourceLayerNonSquareXors state +
    if layer state = [1] then 0
    else sourceNextCurrentNonSquareXors state + cacheDivisionXors state

def sourceLoopHeadNonSquareXors (state : State) : Nat :=
  sourceLayerNonSquareXors state +
    if layer state = [1] then 0 else sourceLayerNonSquareXors state

def sourceRoundNonSquareXors (state : State) : Nat :=
  sourceNextCurrentNonSquareXors state +
    sourceNextCachedNonSquareXors state +
      sourceLoopHeadNonSquareXors state

theorem source_round_non_square_xors_unit (state : State)
    (unit : layer state = [1]) :
    sourceRoundNonSquareXors state = 3 * bucketGcdXors state := by
  simp only [sourceRoundNonSquareXors, sourceNextCurrentNonSquareXors,
    sourceNextCachedNonSquareXors, sourceLoopHeadNonSquareXors,
    sourceLayerNonSquareXors, unit, ite_true]
  omega

theorem source_round_non_square_xors_nonunit (state : State)
    (nonunit : layer state ≠ [1]) :
    sourceRoundNonSquareXors state =
      7 * bucketGcdXors state +
        2 * currentDivisionXors state + cacheDivisionXors state := by
  simp only [sourceRoundNonSquareXors, sourceNextCurrentNonSquareXors,
    sourceNextCachedNonSquareXors, sourceLoopHeadNonSquareXors,
    sourceLayerNonSquareXors, nonunit, ite_false]
  omega

theorem source_round_non_square_xors_le (state : State) (width : Nat)
    (currentBound : state.algebra.current.length ≤ width) :
    sourceRoundNonSquareXors state ≤
      7 * gcdXorCap (width + 2) + 3 * directCap (width + 2) := by
  have gcd := bucket_gcd_xors_le state width currentBound
  have current := current_division_xors_le state width currentBound
  have cache := cache_division_xors_le state width currentBound
  simp only [directCap]
  by_cases unit : layer state = [1]
  · rw [source_round_non_square_xors_unit state unit]
    omega
  · rw [source_round_non_square_xors_nonunit state unit]
    omega

def sourceLoopNonSquareXors (state : State) : Nat := by
  if active : Running state then
    exact sourceRoundNonSquareXors state + sourceLoopNonSquareXors (step state)
  else exact 0
  termination_by measure state
  decreasing_by
    all_goals
      apply measure_decreases
      assumption

theorem source_loop_non_square_xors_le (state : State) (width : Nat)
    (currentBound : state.algebra.current.length ≤ width) :
    sourceLoopNonSquareXors state ≤ (loop state).rounds *
      (7 * gcdXorCap (width + 2) + 3 * directCap (width + 2)) := by
  rw [sourceLoopNonSquareXors, loop]
  split
  · rename_i active
    have nextBound := (step_current_length_le state).trans currentBound
    have later := source_loop_non_square_xors_le (step state) width nextBound
    have current := source_round_non_square_xors_le state width currentBound
    change sourceRoundNonSquareXors state + sourceLoopNonSquareXors (step state) ≤
      ((loop (step state)).rounds + 1) *
        (7 * gcdXorCap (width + 2) + 3 * directCap (width + 2))
    rw [Nat.add_mul]
    omega
  · exact Nat.zero_le _
  termination_by measure state
  decreasing_by
    all_goals
      apply measure_decreases
      assumption

def sourceNonSquareXorSum : (entries : List Layer) →
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) → Nat
  | [], _ => 0
  | entry :: rest, good =>
      sourceLoopNonSquareXors (stateFor entry (good entry List.mem_cons_self)) +
        sourceNonSquareXorSum rest
          (fun later member => good later (List.mem_cons_of_mem _ member))

theorem source_non_square_xor_sum_le_round_sum (entries : List Layer) :
    ∀ (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry)
      (width : Nat),
      SquareFreeDegreeBudget63.weight entries + 1 ≤ width →
      sourceNonSquareXorSum entries good ≤ roundSum entries good *
        (7 * gcdXorCap (width + 2) + 3 * directCap (width + 2)) := by
  induction entries with
  | nil =>
      intro good width bound
      simp [sourceNonSquareXorSum, roundSum]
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
      have current := source_loop_non_square_xors_le
        (stateFor entry first) width currentWidth
      have later := ih laterGood width restBound
      simp only [sourceNonSquareXorSum, roundSum]
      rw [Nat.add_mul]
      omega

def totalSourceNonSquareXors (input : SquareFreeSource63.Input) : Nat :=
  sourceNonSquareXorSum (SquareFreeSource63.run input).entries
    (SquareFreeSource63.run_good input)

theorem total_source_non_square_xors_le_degree
    (input : SquareFreeSource63.Input) :
    totalSourceNonSquareXors input ≤ (denote input.value).natDegree *
      (7 * gcdXorCap ((denote input.value).natDegree + 3) +
        3 * directCap ((denote input.value).natDegree + 3)) := by
  have work := source_non_square_xor_sum_le_round_sum
    (SquareFreeSource63.run input).entries
    (SquareFreeSource63.run_good input)
    ((denote input.value).natDegree + 1)
    (by rw [SquareFreeDegreeBudget63.run_weight])
  have rounds := total_rounds_le_degree input
  have scaled := Nat.mul_le_mul_right
    (7 * gcdXorCap ((denote input.value).natDegree + 1 + 2) +
      3 * directCap ((denote input.value).natDegree + 1 + 2)) rounds
  simpa only [totalSourceNonSquareXors, totalRounds, Nat.add_assoc,
    Nat.reduceAdd] using work.trans scaled

def totalSourceListedXorBits (input : SquareFreeSource63.Input) : Nat :=
  totalKnownWithSquareXorBits input +
    128 * (totalSourceNonSquareXors input + totalInitialDivisionXors input)

theorem total_source_listed_xor_bits_le_degree
    (input : SquareFreeSource63.Input) :
    totalSourceListedXorBits input ≤
      (denote input.value).natDegree *
        (128 * ((7 * 2) +
          8 * (128 * (((denote input.value).natDegree + 1) *
            ((denote input.value).natDegree + 1))))) +
      (denote input.value).natDegree * 128 *
        (8 * (128 * squareDivisionXorCap
          ((denote input.value).natDegree + 1))) +
      (denote input.value).natDegree * 128 *
        (7 * gcdXorCap ((denote input.value).natDegree + 3) +
          4 * directCap ((denote input.value).natDegree + 3)) := by
  have known := total_known_with_square_xor_bits_le_degree input
  have rounds := total_source_non_square_xors_le_degree input
  have initial := total_initial_division_xors_le_degree input
  have remaining :
      totalSourceNonSquareXors input + totalInitialDivisionXors input ≤
        (denote input.value).natDegree *
          (7 * gcdXorCap ((denote input.value).natDegree + 3) +
            4 * directCap ((denote input.value).natDegree + 3)) := by
    calc
      _ ≤ (denote input.value).natDegree *
            (7 * gcdXorCap ((denote input.value).natDegree + 3) +
              3 * directCap ((denote input.value).natDegree + 3)) +
          (denote input.value).natDegree *
            directCap ((denote input.value).natDegree + 3) :=
        Nat.add_le_add rounds (by simpa only [directCap] using initial)
      _ = _ := by ring
  have scaled := Nat.mul_le_mul_left 128 remaining
  unfold totalSourceListedXorBits
  calc
    _ ≤ (denote input.value).natDegree *
          (128 * ((7 * 2) +
            8 * (128 * (((denote input.value).natDegree + 1) *
              ((denote input.value).natDegree + 1))))) +
        (denote input.value).natDegree * 128 *
          (8 * (128 * squareDivisionXorCap
            ((denote input.value).natDegree + 1))) +
        128 * ((denote input.value).natDegree *
          (7 * gcdXorCap ((denote input.value).natDegree + 3) +
            4 * directCap ((denote input.value).natDegree + 3))) :=
      Nat.add_le_add known scaled
    _ = _ := by ring

end Cryptopals.PolynomialDdfSourceXorBudget63
